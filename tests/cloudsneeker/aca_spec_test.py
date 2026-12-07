"""Container Apps specs keep secrets out of plain env and wake scan jobs on every queue."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location(
    "aca_spec", ROOT / "cloudsneeker" / "deploy" / "aca" / "aca_spec.py"
)
aca_spec = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(aca_spec)

CTX = {
    "location": "southindia",
    "resource_group": "rg",
    "environment_id": "/subscriptions/s/env",
    "identity_id": "/subscriptions/s/identity",
    "acr_server": "csacr.azurecr.io",
    "postgres_host": "pg.private.postgres.database.azure.com",
    "api_host": "cloudsneeker-api.example.southindia.azurecontainerapps.io",
}
DOTENV = {
    "POSTGRES_PASSWORD": "db-pass",
    "DJANGO_TOKEN_SIGNING_KEY": "-----BEGIN KEY-----\\nabc",
    "DJANGO_SECRETS_ENCRYPTION_KEY": "fernet",
    "DJANGO_LOGGING_LEVEL": "INFO",
    "AUTH_SECRET": "browser-only",
    "POSTGRES_HOST": "postgres",
    "CLOUDSNEEKER_API_HOST": "old.cloudapp.azure.com",
    "SOCIAL_GITHUB_OAUTH_CALLBACK_URL": "https://old.cloudapp.azure.com/cb",
    "NEO4J_PASSWORD": "graph-pass",
}


def _specs():
    return aca_spec.build(DOTENV, CTX, "abc123")


def _env(spec):
    return {
        e["name"]: e for e in spec["properties"]["template"]["containers"][0]["env"]
    }


def test_secret_values_only_appear_as_container_app_secrets():
    api = _specs()["cloudsneeker-api"]
    env = _env(api)
    for key in (
        "POSTGRES_PASSWORD",
        "DJANGO_TOKEN_SIGNING_KEY",
        "DJANGO_SECRETS_ENCRYPTION_KEY",
    ):
        assert "value" not in env[key]
        assert env[key]["secretRef"] == aca_spec.secret_name(key)
    secrets = {
        s["name"]: s["value"] for s in api["properties"]["configuration"]["secrets"]
    }
    assert secrets["postgres-password"] == "db-pass"
    assert env["DJANGO_LOGGING_LEVEL"] == {
        "name": "DJANGO_LOGGING_LEVEL",
        "value": "INFO",
    }


def test_browser_settings_stay_out_and_hosts_point_at_the_new_platform():
    env = _env(_specs()["cloudsneeker-api"])
    assert "AUTH_SECRET" not in env
    assert env["POSTGRES_HOST"]["value"] == CTX["postgres_host"]
    assert env["PGSSLMODE"]["value"] == "require"
    assert (
        env["SOCIAL_GITHUB_OAUTH_CALLBACK_URL"]["value"]
        == f"https://{CTX['api_host']}/cb"
    )
    assert CTX["api_host"] in env["DJANGO_ALLOWED_HOSTS"]["value"]


def test_scan_job_wakes_for_every_heavy_queue_and_priority_list():
    job = _specs()["cloudsneeker-scan-job"]
    rules = job["properties"]["configuration"]["eventTriggerConfig"]["scale"]["rules"]
    lists = {rule["metadata"]["listName"] for rule in rules}
    for queue in ("scans", "scan-reports", "compliance", "attack-paths-scans"):
        assert queue in lists  # priority 0
        assert f"{queue}\x06\x166" in lists  # default priority 6 (kombu)
    command = job["properties"]["template"]["containers"][0]["command"]
    assert command[command.index("--pool") + 1] == "solo"
    assert {"name": "CLOUDSNEEKER_WORKER_ONE_SHOT", "value": "1"} in (
        job["properties"]["template"]["containers"][0]["env"]
    )


def test_beat_runs_in_exactly_one_light_worker():
    worker = _specs()["cloudsneeker-worker-light"]
    scale = worker["properties"]["template"]["scale"]
    assert scale == {"minReplicas": 1, "maxReplicas": 1}
    assert "-B" in worker["properties"]["template"]["containers"][0]["command"]


def test_read_env_strips_quotes_and_keeps_escapes(tmp_path):
    path = tmp_path / ".env"
    path.write_text("# c\nA=\"x\\ny\"\nB='z'\nC=plain=eq\n\n", encoding="utf-8")
    assert aca_spec.read_env(path) == {"A": "x\\ny", "B": "z", "C": "plain=eq"}
