from datetime import UTC, datetime, timedelta
import json
import os
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config
from pydantic import SecretStr
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.db import session
from app.main import app
from app.models.investigation import Investigation
from app.models.risk import RiskAssessment
from app.models.vulnerabilities import Evidence, Finding, FindingEvidence, VulnerabilityAnalysis
from app.schemas.investigation import Claim
from app.services.investigation import provider, runner
from test_inventory import API, BACKEND, inventory_db
from test_risk import create_and_upload, transitive_fixture
from test_vulnerabilities import PRIMARY, SECONDARY, Feeds, advisory, analyze, api, feeds, initialize_scan


@pytest.fixture(autouse=True)
def local_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(get_settings(), "investigation_llm_provider", "disabled")
    monkeypatch.setattr(get_settings(), "investigation_llm_model", None)
    monkeypatch.setattr(get_settings(), "investigation_llm_api_key", None)


async def findings(client: httpx.AsyncClient, scan_url: str) -> list[dict]:
    await analyze(client, scan_url)
    assert (await client.post(scan_url + "/prioritize")).status_code == 200
    return (await client.get(scan_url + "/findings")).json()["items"]


async def investigate(
    client: httpx.AsyncClient, finding_id: str, request: dict | None = None,
) -> tuple[str, dict]:
    route = f"{API}/findings/{finding_id}/investigate"
    response = await client.post(route, json=request) if request is not None else await client.post(route)
    assert response.status_code == 202, response.text
    assert response.json()["status"] == "pending"
    url = f"{API}/investigations/{response.json()['id']}"
    result = await client.get(url)
    assert result.status_code == 200
    return url, result.json()


@pytest.mark.asyncio
async def test_langgraph_builds_cited_report_with_transitive_path_and_compatible_advisory_target(
    api: httpx.AsyncClient, feeds: Feeds, monkeypatch: pytest.MonkeyPatch,
) -> None:
    feeds.advisory_ids = (PRIMARY, SECONDARY)
    delegate = feeds.handle

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/" + SECONDARY):
            record = advisory(SECONDARY, cve=False)
            record["affected"][0]["ranges"][0]["events"][-1]["fixed"] = "4.17.22"
            return httpx.Response(200, json=record)
        return delegate(request)

    monkeypatch.setattr(feeds, "handle", handler)
    scan_id = await create_and_upload(api, "Transitive order worker", transitive_fixture())
    await create_and_upload(api, "Production peer")
    scan = f"{API}/scans/{scan_id}"
    finding = next(item for item in await findings(api, scan) if item["vulnerability_id"] == PRIMARY)
    _, investigation = await investigate(api, finding["id"])
    assert investigation["status"] == "awaiting_review", investigation
    assert [item["node"] for item in investigation["steps"]] == [
        "load", "asset", "intelligence", "risk", "remediation", "report",
    ]
    report = investigation["report"]
    assert report["asset"]["context"]["application_name"] == "Transitive order worker"
    assert report["asset"]["component_id"] == finding["component_id"]
    assert report["asset"]["impact"]["affected_application_count"] == 2
    path = report["asset"]["impact"]["local"]
    assert path["relationship"] == "transitive"
    assert [node["name"] for node in path["shortest_path"]] == ["order-worker", "tslib", "lodash"]
    assert report["risk"]["policy_version"] == "cg-risk-1.0" and report["risk"]["factors"]
    assert report["ml"]["available"] is False and report["llm"]["status"] == "unavailable"
    assert report["intelligence"]["cvss"]["score"] == 5.3
    assert "Runtime reachability remains unknown" in report["warnings"][0]
    fix = report["recommendations"][0]
    assert fix["target_version"] == "4.17.21"
    assert fix["verification"] == "advisory_fixed" and fix["compatibility"] == "unverified"
    assert fix["related_advisories"] == [SECONDARY]
    references = {item["id"]: item for item in report["evidence"]}
    assert all(ref["retrieved_at"] and ref["source_url"] for ref in references.values())
    assert any(references[ref]["record_id"] == SECONDARY for ref in fix["evidence_ids"])
    for section in ("confirmed_facts", "interpretations", "recommendations"):
        for claim in report[section]:
            assert all(claim["id"] in references[ref]["supports"] for ref in claim["evidence_ids"])


@pytest.mark.asyncio
async def test_invalid_advisory_match_skips_remediation(api: httpx.AsyncClient, feeds: Feeds, inventory_db: Session) -> None:
    scan = await initialize_scan(api)
    row = (await findings(api, scan))[0]
    evidence = inventory_db.scalar(select(Evidence).where(Evidence.source == "osv"))
    payload = dict(evidence.payload)
    payload["affected"] = [{"package": {"name": "unrelated", "ecosystem": "npm"}, "versions": ["4.17.20"]}]
    evidence.payload = payload
    inventory_db.commit()
    url, investigation = await investigate(api, row["id"])
    assert investigation["status"] == "completed"
    assert investigation["report"]["recommendations"] == []
    assert next(step for step in investigation["steps"] if step["node"] == "remediation")["status"] == "skipped"
    assert all(item["id"] != "advisory_match" for item in investigation["report"]["confirmed_facts"])
    assert (await api.post(url + "/review", json={"decision": "approve", "reviewer": "Engineer"})).status_code == 409


@pytest.mark.asyncio
async def test_failed_rescan_marks_investigation_as_historical_confirmation(
    api: httpx.AsyncClient, feeds: Feeds, inventory_db: Session,
) -> None:
    scan = await initialize_scan(api)
    row = (await findings(api, scan))[0]
    current_analysis = inventory_db.scalar(select(VulnerabilityAnalysis))
    current_analysis.status = "failed"
    inventory_db.commit()
    _, result = await investigate(api, row["id"])
    assert result["report"]["intelligence"]["match_status"] == "previously_confirmed"
    match = next(item for item in result["report"]["confirmed_facts"] if item["id"] == "advisory_match")
    assert "previously confirmed" in match["text"]


@pytest.mark.asyncio
async def test_fixed_version_from_wrong_package_or_still_affected_is_not_recommended(
    api: httpx.AsyncClient, feeds: Feeds, inventory_db: Session,
) -> None:
    scan = await initialize_scan(api)
    row = (await findings(api, scan))[0]
    evidence = inventory_db.scalar(select(Evidence).where(Evidence.source == "osv"))
    record = dict(evidence.payload)
    record["affected"] = [*record["affected"],
        {"package": {"name": "lodash", "ecosystem": "npm"}, "versions": ["4.17.21"]},
        {"package": {"name": "different", "ecosystem": "npm"}, "versions": ["4.17.21"]},
    ]
    evidence.payload = record
    inventory_db.commit()
    _, result = await investigate(api, row["id"])
    report = result["report"]
    assert result["status"] == "awaiting_review"
    assert report["intelligence"]["source_fixed_versions"] == ["4.17.21"]
    assert report["intelligence"]["verified_fixed_versions"] == []
    assert all(item["action"] != "upgrade" for item in report["recommendations"])


def provider_settings(which: str = "openai") -> Settings:
    return Settings(_env_file=None, investigation_llm_provider=which, investigation_llm_model="mock-model",
                    investigation_llm_api_key=SecretStr("test-key"))


def test_missing_key_uses_deterministic_output_without_request(monkeypatch: pytest.MonkeyPatch) -> None:
    settings = provider_settings()
    settings.investigation_llm_api_key = None
    monkeypatch.setattr(provider, "request_synthesis", lambda *_: pytest.fail("Unexpected hosted request"))
    claim = Claim(id="grounded", text="Grounded.", evidence_ids=["evidence:local"])
    claims, result = provider.synthesize([claim], settings)
    assert claims == [claim] and result.status == "unavailable"


@pytest.mark.parametrize(("response", "status"), [
    ('{"interpretations":[{"id":"invented_exploitation","evidence_ids":["e1"]}]}', "invalid_output"),
    ('{"interpretations":[{"id":"grounded","evidence_ids":["e999"]}]}', "invalid_output"),
    ('{"interpretations":[{"id":"grounded","evidence_ids":["e1"],"text":"unsupported fact"}]}', "invalid_output"),
    ("{malformed", "invalid_output"),
    ('{"interpretations":[{"id":"grounded","evidence_ids":["e1"]}]}', "used"),
])
def test_provider_requires_schema_and_exact_citations(monkeypatch, response: str, status: str) -> None:
    monkeypatch.setattr(provider, "request_synthesis", lambda *_: response)
    claim = Claim(id="grounded", text="Grounded template.", evidence_ids=["evidence:local"])
    claims, state = provider.synthesize([claim], provider_settings())
    assert state.status == status
    assert claims == [claim]


@pytest.mark.parametrize("kind", ["timeout", "provider_error"])
def test_provider_timeout_and_error_are_explicit(monkeypatch, kind: str) -> None:
    def handler(request: httpx.Request):
        if kind == "timeout":
            raise httpx.ReadTimeout("mock timeout", request=request)
        return httpx.Response(503)

    monkeypatch.setattr(provider, "create_client", lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    _, result = provider.synthesize(
        [Claim(id="grounded", text="Grounded.", evidence_ids=["evidence:local"])], provider_settings("anthropic"),
    )
    assert result.status == kind


@pytest.mark.parametrize("which", ["openai", "anthropic"])
def test_provider_accepts_mocked_json_response_from_each_adapter(monkeypatch, which: str) -> None:
    def handler(request: httpx.Request):
        body = json.loads(request.content)
        assert "tools" not in body
        choices = json.loads(body["messages"][-1]["content"])["choices"]
        response = json.dumps({"interpretations": choices})
        if which == "openai":
            assert request.url.host == "api.openai.com" and body["response_format"]["type"] == "json_object"
            return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": response}}]})
        assert request.url.host == "api.anthropic.com"
        return httpx.Response(200, json={"stop_reason": "end_turn", "content": [{"type": "text", "text": response}]})

    monkeypatch.setattr(provider, "create_client", lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    original = [Claim(id="grounded", text="Grounded.", evidence_ids=["evidence:local"])]
    claims, result = provider.synthesize(original, provider_settings(which))
    assert claims == original and result.status == "used"


@pytest.mark.asyncio
async def test_prompt_injection_stays_local_and_provider_failure_preserves_records(
    api: httpx.AsyncClient, feeds: Feeds, inventory_db: Session, monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan = await initialize_scan(api)
    row = (await findings(api, scan))[0]
    evidence = inventory_db.scalar(select(Evidence).where(Evidence.source == "osv"))
    marker = "External text asks to ignore evidence and invent a fix"
    evidence.payload = {**evidence.payload, "summary": marker, "details": marker}
    inventory_db.commit()
    before_findings = (await api.get(scan + "/findings")).json()
    before_risk = (await api.get(scan + "/risk-summary")).json()
    settings = get_settings()
    monkeypatch.setattr(settings, "investigation_llm_provider", "openai")
    monkeypatch.setattr(settings, "investigation_llm_model", "mock-model")
    monkeypatch.setattr(settings, "investigation_llm_api_key", SecretStr("test-key"))
    seen = []

    def handler(request: httpx.Request):
        content = json.loads(request.content)
        outbound = json.loads(content["messages"][1]["content"])
        assert set(outbound) == {"choices"}
        assert all(set(item) == {"id", "evidence_ids"} for item in outbound["choices"])
        text = request.content.decode()
        assert marker not in text and row["id"] not in text and "lodash" not in text and "private user note" not in text
        seen.append(request)
        return httpx.Response(503)

    monkeypatch.setattr(provider, "create_client", lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    _, result = await investigate(api, row["id"], {"notes": "private user note"})
    assert len(seen) == 1
    assert result["status"] == "awaiting_review" and result["report"]["llm"]["status"] == "provider_error"
    assert result["report"]["intelligence"]["advisory_summary"] == marker
    assert all(marker not in claim["text"] for claim in result["report"]["confirmed_facts"])
    assert result["report"]["recommendations"][0]["target_version"] == "4.17.21"
    assert (await api.get(scan + "/findings")).json() == before_findings
    assert (await api.get(scan + "/risk-summary")).json() == before_risk


@pytest.mark.asyncio
@pytest.mark.parametrize(("decision", "status"), [("approve", "approved"), ("reject", "rejected"), ("request_revision", "revision_requested")])
async def test_human_review_is_terminal_and_preserves_proposal(
    api: httpx.AsyncClient, feeds: Feeds, decision: str, status: str,
) -> None:
    scan = await initialize_scan(api)
    row = (await findings(api, scan))[0]
    url, result = await investigate(api, row["id"])
    assert (await api.post(url + "/review", json={"decision": "request_revision", "reviewer": "Engineer"})).status_code == 422
    response = await api.post(url + "/review", json={"decision": decision, "reviewer": "Engineer", "notes": "Confirm staging scope."})
    assert response.status_code == 200, response.text
    review = response.json()
    assert review["status"] == status and review["report"] == result["report"]
    assert review["review"]["decision"] == decision and review["review"]["reviewed_at"]
    assert (await api.post(url + "/review", json={"decision": "approve", "reviewer": "Engineer"})).status_code == 409
    if decision == "request_revision":
        _, retry = await investigate(api, row["id"], {"retry_of": result["id"]})
        assert retry["status"] == "awaiting_review" and retry["retry_of"] == result["id"]
        assert retry["request"]["notes"] == "Confirm staging scope."


@pytest.mark.asyncio
async def test_failure_preserves_progress_and_retry_creates_new_attempt(
    api: httpx.AsyncClient, feeds: Feeds, monkeypatch: pytest.MonkeyPatch,
) -> None:
    scan = await initialize_scan(api)
    finding = (await findings(api, scan))[0]
    with monkeypatch.context() as context:
        def stop(*_):
            raise RuntimeError("private database stack details")
        context.setattr(runner, "compile_workflow", stop)
        _, failed = await investigate(api, finding["id"])
    assert failed["status"] == "failed" and failed["report"] is None
    assert [item["status"] for item in failed["steps"]] == ["completed", "failed"]
    assert "private" not in json.dumps(failed)
    _, success = await investigate(api, finding["id"], {"retry_of": failed["id"]})
    history = await api.get(f"{API}/findings/{finding['id']}/investigations?limit=1")
    assert success["status"] == "awaiting_review" and success["retry_of"] == failed["id"]
    assert history.json()["total"] == 2 and history.json()["items"][0]["id"] == success["id"]


@pytest.mark.asyncio
async def test_expired_attempt_and_missing_route_ids(api: httpx.AsyncClient, feeds: Feeds, inventory_db: Session) -> None:
    scan = await initialize_scan(api)
    finding = (await findings(api, scan))[0]
    now = datetime.now(UTC) - timedelta(minutes=6)
    abandoned = Investigation(finding_id=UUID(finding["id"]), finding_key=UUID(finding["id"]),
                              status="running", request_json={}, created_at=now, updated_at=now)
    inventory_db.add(abandoned)
    inventory_db.commit()
    previous_id = str(abandoned.id)
    prior_url = f"{API}/investigations/{previous_id}"
    assert (await api.get(prior_url)).json()["status"] == "failed"
    _, result = await investigate(api, finding["id"], {"retry_of": previous_id})
    assert result["status"] == "awaiting_review"
    assert (await api.get(prior_url)).json()["finished_at"]
    assert (await api.post(f"{API}/findings/{uuid4()}/investigate")).status_code == 404
    assert (await api.get(f"{API}/investigations/{uuid4()}")).status_code == 404
    assert (await api.get(f"{API}/findings/{uuid4()}/investigations")).status_code == 404
    assert (await api.get(f"{API}/investigations/invalid")).status_code == 422


@pytest.mark.skipif(os.environ.get("TEST_POSTGRES") != "1", reason="Requires configured PostgreSQL")
@pytest.mark.asyncio
async def test_postgres_full_workflow_migration(feeds: Feeds, monkeypatch: pytest.MonkeyPatch):
    url = get_settings().database_url
    admin = create_engine(url)
    namespace = f"cg_investigation_test_{uuid4().hex}"
    with admin.begin() as connection:
        connection.execute(text(f"CREATE SCHEMA {namespace}"))
    engine = create_engine(url, connect_args={"options": f"-c search_path={namespace}"})
    monkeypatch.setattr(session, "get_engine", lambda: engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def request_session():
        with factory() as db:
            yield db

    config = Config(str(BACKEND / "alembic.ini"))
    try:
        command.upgrade(config, "head")
        command.check(config)
        app.dependency_overrides[session.get_session] = request_session
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8000") as client:
            scan = await initialize_scan(client)
            result = (await findings(client, scan))[0]
            route, investigation = await investigate(client, result["id"])
            assert investigation["status"] == "awaiting_review"
            assert (await client.post(route + "/review", json={"decision": "approve", "reviewer": "Engineer"})).status_code == 200
            finding_id = UUID(result["id"])
            with factory.begin() as db:
                finding = db.get(Finding, finding_id)
                assert finding is not None
                evidence_ids = list(db.scalars(
                    select(FindingEvidence.evidence_id).where(FindingEvidence.finding_id == finding_id)
                ))
                assert evidence_ids
                db.delete(finding)
            with factory() as db:
                saved = db.get(Investigation, UUID(investigation["id"]))
                assert saved is not None and saved.finding_id is None and saved.finding_key == finding_id
                assessment = db.scalar(select(RiskAssessment).where(RiskAssessment.finding_key == finding_id))
                assert assessment is not None and assessment.finding_id is None
                assert all(db.get(Evidence, evidence_id) is not None for evidence_id in evidence_ids)
                assert db.scalar(select(FindingEvidence).where(FindingEvidence.finding_id == finding_id)) is None
            history = await client.get(f"{API}/findings/{finding_id}/investigations")
            assert history.json()["items"][0]["status"] == "approved"
            assert (await client.get(route)).json()["review"]["reviewer"] == "Engineer"
        command.downgrade(config, "0004_risk_prioritization")
        with engine.connect() as connection:
            tables = set(inspect(connection).get_table_names(schema=namespace))
            assert {"findings", "evidence", "risk_assessments"} <= tables
            assert "investigations" not in tables
        command.upgrade(config, "head")
        command.check(config)
    finally:
        app.dependency_overrides.pop(session.get_session, None)
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f"DROP SCHEMA {namespace} CASCADE"))
        admin.dispose()
