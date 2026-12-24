"""Exercise Compose profiles and feature gates without a daemon or databases."""

import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "cloudsneeker/deploy"
SWITCH = "CLOUDSNEEKER_ATTACK_PATHS_ENABLED"
SPEC = importlib.util.spec_from_file_location(
    "deployment_switch", ROOT / "api/src/backend/cloudsneeker_api/attack_paths.py"
)
switch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(switch)


def test_disabled_schedule_keeps_other_jobs_and_preserves_source(monkeypatch):
    jobs = {
        "normal": SimpleNamespace(task="ordinary"),
        "clean": SimpleNamespace(task="attack-paths-cleanup-stale-scans"),
        "reap": SimpleNamespace(task="attack-paths-reap-orphaned-tmp-databases"),
    }
    monkeypatch.delenv(SWITCH, raising=False)
    assert switch.enabled_schedule(jobs) == jobs
    monkeypatch.setenv(SWITCH, " OFF ")
    assert switch.enabled_schedule(jobs) == {"normal": jobs["normal"]}
    assert len(jobs) == 3


@pytest.mark.parametrize("disabled", ["off", " false ", "no", "0"])
def test_no_graph_credentials_read_when_disabled(monkeypatch, disabled):
    monkeypatch.setenv(SWITCH, disabled)
    assert switch.graph_connection(lambda key: pytest.fail(key)) == {}
    monkeypatch.setenv(SWITCH, "true")
    assert switch.graph_connection(str) == {
        key: f"NEO4J_{key}" for key in ("HOST", "PORT", "USER", "PASSWORD")
    }


def render_stack(tmp_path, light=False, vm=False):
    docker = shutil.which("docker")
    if not docker:
        pytest.skip("Docker Compose CLI is required for merge tests")
    config = tmp_path / ".env"
    config.write_text(
        "POSTGRES_ADMIN_USER=dummy\nPOSTGRES_ADMIN_PASSWORD=dummy\n"
        "POSTGRES_DB=dummy\nNEO4J_USER=dummy\nNEO4J_PASSWORD=dummy\n"
        "CLOUDSNEEKER_ATTACK_PATHS_ENABLED=true\n",
        encoding="utf-8",
    )
    args = [
        docker, "compose", "--project-directory", str(tmp_path),
        "--env-file", str(config), "-p", "synthetic", "-f", str(DEPLOY / "docker-compose.yml"),
    ]
    if light:
        args += ["-f", str(DEPLOY / "compose.light.yml")]
    if vm:
        args += ["-f", str(DEPLOY / "vm/compose.yml")]
    env = {k: v for k, v in os.environ.items() if not k.startswith("COMPOSE_")}
    result = subprocess.run(
        args + ["config", "--format", "json"],
        check=True, env=env, capture_output=True, timeout=30, stdin=subprocess.DEVNULL,
    )
    return json.loads(result.stdout)["services"]


@pytest.mark.parametrize("vm", [False, True])
def test_full_stack_keeps_graph_and_all_workers(tmp_path, vm):
    services = render_stack(tmp_path, vm=vm)
    api = services["cloudsneeker-api"]
    assert api["depends_on"]["neo4j"]["condition"] == "service_healthy"
    assert api["environment"][SWITCH] == "true"
    assert {"neo4j", "valkey", "cloudsneeker-mcp", "cloudsneeker-worker-light"} <= services.keys()
    assert "attack-paths-scans" in " ".join(services["cloudsneeker-worker"]["entrypoint"])


def test_light_stack_keeps_all_non_graph_queues(tmp_path):
    services = render_stack(tmp_path, light=True)
    assert {"neo4j", "cloudsneeker-worker-light", "cloudsneeker-mcp"}.isdisjoint(services)
    api = services["cloudsneeker-api"]
    assert set(api["depends_on"]) == {"api-init", "postgres", "valkey"}
    for name in ("api", "worker", "worker-beat", "ui"):
        assert services[f"cloudsneeker-{name}"]["environment"][SWITCH] == "false"
    worker = services["cloudsneeker-worker"]["entrypoint"]
    assert set(worker[worker.index("-Q") + 1].split(",")) == {
        "celery", "scans", "scan-reports", "compliance", "overview",
        "integrations", "deletion", "backfill",
    }
    assert worker[worker.index("--concurrency") + 1] == "1"
    assert services["valkey"]["volumes"][0]["target"] == "/data"


def test_deletion_requires_graph_cleanup_before_mutation(monkeypatch):
    monkeypatch.setenv(SWITCH, "false")
    with pytest.raises(switch.GraphCleanupUnavailable, match="graph cleanup"):
        switch.require_graph_cleanup()
    with pytest.raises(ValueError, match="full stack"):
        switch.require_graph_cleanup(ValueError)

    monkeypatch.setenv(SWITCH, "true")
    switch.require_graph_cleanup()
