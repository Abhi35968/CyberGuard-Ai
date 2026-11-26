import json
from time import monotonic

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.core.config import Settings
from app.schemas.investigation import Claim, LlmRead, Ref


class Selection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    id: str = Field(min_length=1, max_length=60)
    evidence_ids: list[Ref] = Field(min_length=1, max_length=16)


class SynthesisSelection(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    interpretations: list[Selection] = Field(min_length=1, max_length=8)


class InvalidProviderOutput(ValueError):
    pass


class ProviderFailure(Exception):
    pass


PROMPT = (
    "Organize a vulnerability-triage report for an engineer. Select and order the most relevant "
    "supported interpretation IDs from the supplied choices. Output only a JSON object with "
    "interpretations, an array of objects containing id and evidence_ids. For every selected "
    "interpretation, copy its complete evidence_ids array. Use only the supplied IDs. "
    "The application renders the interpretation text and owns all facts and recommendations."
)


def create_client() -> httpx.Client:
    return httpx.Client(timeout=httpx.Timeout(8.0, connect=3.0), follow_redirects=False)


def request_synthesis(provider: str, model: str, key: str, choices: list[dict]) -> str:
    content = json.dumps({"choices": choices}, separators=(",", ":"))
    if provider == "openai":
        url = "https://api.openai.com/v1/chat/completions"
        headers = {"Authorization": f"Bearer {key}"}
        body = {
            "model": model, "max_completion_tokens": 512, "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": PROMPT}, {"role": "user", "content": content}],
        }
    else:
        url = "https://api.anthropic.com/v1/messages"
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
        body = {
            "model": model, "max_tokens": 512, "system": PROMPT,
            "messages": [{"role": "user", "content": content}],
        }
    start = monotonic()
    chunks = bytearray()
    with create_client() as client, client.stream("POST", url, headers=headers, json=body) as response:
        if response.status_code != 200:
            raise ProviderFailure()
        for chunk in response.iter_bytes():
            if monotonic() - start > 12:
                raise httpx.ReadTimeout("Hosted synthesis deadline exceeded.")
            if len(chunks) + len(chunk) > 65536:
                raise InvalidProviderOutput()
            chunks.extend(chunk)
    try:
        payload = json.loads(chunks)
        if provider == "openai":
            choice = payload["choices"][0]
            if choice["finish_reason"] != "stop":
                raise InvalidProviderOutput()
            content = choice["message"]["content"]
        else:
            if payload["stop_reason"] != "end_turn":
                raise InvalidProviderOutput()
            content = "\n".join(block["text"] for block in payload["content"] if block["type"] == "text")
        if not isinstance(content, str) or len(content) > 12000:
            raise InvalidProviderOutput()
        return content
    except (ValueError, KeyError, IndexError, TypeError, RecursionError) as exc:
        raise InvalidProviderOutput() from exc


def synthesize(choices: list[Claim], settings: Settings) -> tuple[list[Claim], LlmRead]:
    provider, model = settings.investigation_llm_provider, settings.investigation_llm_model
    key = settings.investigation_llm_api_key
    if provider == "disabled" or not model or not key or not key.get_secret_value().strip():
        return choices, LlmRead(status="unavailable", detail="Hosted synthesis is disabled or missing configuration.")
    # Send generic interpretation codes and opaque, per-request tokens only.
    # Advisory text, notes, record IDs, package names, and application context stay local.
    tokens = {ref: f"e{index}" for index, ref in enumerate(sorted({
        ref for claim in choices for ref in claim.evidence_ids
    }), start=1)}
    claims = {claim.id: claim for claim in choices}
    permitted = {claim.id: [tokens[ref] for ref in claim.evidence_ids] for claim in choices}
    options = [{"id": identifier, "evidence_ids": refs} for identifier, refs in permitted.items()]
    try:
        raw = request_synthesis(provider, model, key.get_secret_value(), options)
        result = SynthesisSelection.model_validate_json(raw)
        seen = set()
        for item in result.interpretations:
            if (
                item.id in seen or item.id not in permitted
                or len(item.evidence_ids) != len(permitted[item.id])
                or set(item.evidence_ids) != set(permitted[item.id])
            ):
                raise InvalidProviderOutput()
            seen.add(item.id)
        return [claims[item.id] for item in result.interpretations], LlmRead(
            status="used", provider=provider, model=model,
            detail="Hosted synthesis ordered supported interpretations. Evidence and remediation facts were generated locally.",
        )
    except httpx.TimeoutException:
        return choices, LlmRead(status="timeout", provider=provider, model=model, detail="Hosted synthesis timed out. The report uses the deterministic interpretation order.")
    except (httpx.HTTPError, ProviderFailure):
        return choices, LlmRead(status="provider_error", provider=provider, model=model, detail="Hosted synthesis was unavailable. The report uses the deterministic interpretation order.")
    except (ValidationError, InvalidProviderOutput, RecursionError):
        return choices, LlmRead(status="invalid_output", provider=provider, model=model, detail="Hosted output failed schema or evidence validation. The report uses the deterministic interpretation order.")
