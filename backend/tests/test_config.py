from pathlib import Path

import pytest

from app.core.config import Settings


def test_settings_load_dotenv_and_prefer_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in (
        "APP_NAME", "POSTGRES_HOST", "POSTGRES_PORT", "POSTGRES_DB",
        "POSTGRES_USER", "POSTGRES_PASSWORD",
    ):
        monkeypatch.delenv(name, raising=False)

    env_file = tmp_path / ".env"
    env_file.write_text(
        "APP_NAME=CyberGuard Test\nPOSTGRES_PORT=5433\n"
        "POSTGRES_DB=cyberguard_test\nPOSTGRES_PASSWORD='p@ss%word'\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("POSTGRES_PORT", "5434")

    settings = Settings(_env_file=env_file)
    assert settings.app_name == "CyberGuard Test"
    assert settings.postgres_port == 5434
    assert settings.database_url.database == "cyberguard_test"
    assert settings.database_url.password == "p@ss%word"
    assert "p@ss%word" not in str(settings.database_url)
