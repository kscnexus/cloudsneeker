"""Write the Container Apps specs (JSON, which `az --yaml` accepts) from a .env.

Runs on the VM with the standard library only. Secret values never reach the
command line: each one becomes a Container Apps secret, and the app reads it
through `secretRef`.

    python3 aca_spec.py --env .env --context context.json --out build/

`context.json` holds the resource ids and hostnames provision.sh created.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

# Variables the browser app or the VM stack use; the Container Apps backend does not.
DROP = re.compile(
    r"^(AUTH_|UI_|NEXT_PUBLIC_|CLOUDSNEEKER_(UI|API|MCP)_VERSION$|CLOUDSNEEKER_REGISTRY$|RSS_FEED_SOURCES$)"
)
SECRET = re.compile(r"(PASSWORD|SECRET|_KEY|TOKEN|DSN)")

OUTPUT_DIR = "/tmp/prowler_api_output"
VULN_DB_DIR = "/var/cache/cloudsneeker/vuln-db"
# Azure Files mounts as root unless told otherwise; the images run as uid 1000.
MOUNT_OPTIONS = "uid=1000,gid=1000,dir_mode=0770,file_mode=0660,mfsymlinks,nobrl"

HEAVY_QUEUES = ("scans", "scan-reports", "compliance", "attack-paths-scans")
LIGHT_QUEUES = "celery,overview,integrations,deletion,backfill"
# kombu's Redis transport keeps one list per priority step; tasks here use the
# default priority (6) or 0, so a job starts for a message in either list.
PRIORITY_SUFFIXES = ("", "\x06\x166")

# Third-party images, imported into the registry once by provision.sh.
VALKEY_TAG = "8-alpine"
NEO4J_TAG = "5.26.27.0"

CELERY = ["uv", "run", "python", "-m", "celery", "-A", "config.celery", "worker"]


def read_env(path: Path) -> dict[str, str]:
    values = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key.strip()] = value
    return values


def secret_name(key: str) -> str:
    return key.lower().replace("_", "-")


def env_block(values: dict[str, str]) -> tuple[list[dict], list[dict]]:
    env, secrets = [], []
    for key, value in sorted(values.items()):
        if SECRET.search(key) and value:
            secrets.append({"name": secret_name(key), "value": value})
            env.append({"name": key, "secretRef": secret_name(key)})
        else:
            env.append({"name": key, "value": value})
    return env, secrets


def backend_env(dotenv: dict[str, str], ctx: dict) -> dict[str, str]:
    values = {k: v for k, v in dotenv.items() if not DROP.match(k)}
    api_url = f"https://{ctx['api_host']}"
    values.update(
        {
            "POSTGRES_HOST": ctx["postgres_host"],
            "POSTGRES_PORT": "5432",
            "PGSSLMODE": "require",
            "VALKEY_HOST": "cloudsneeker-valkey",
            "VALKEY_PORT": "6379",
            "NEO4J_HOST": "cloudsneeker-neo4j",
            "NEO4J_PORT": "7687",
            "CLOUDSNEEKER_API_HOST": ctx["api_host"],
            "API_BASE_URL": f"{api_url}/api/v1",
            "DJANGO_ALLOWED_HOSTS": ",".join(
                h for h in (ctx["api_host"], "localhost", "127.0.0.1") if h
            ),
            "DJANGO_TMP_OUTPUT_DIRECTORY": OUTPUT_DIR,
            "CLOUDSNEEKER_VULN_DB_CACHE_DIR": VULN_DB_DIR,
            "DJANGO_WORKERS": ctx.get("api_workers", "3"),
        }
    )
    for key in ("SOCIAL_GOOGLE_OAUTH_CALLBACK_URL", "SOCIAL_GITHUB_OAUTH_CALLBACK_URL", "SAML_SSO_CALLBACK_URL"):
        if values.get(key) and dotenv.get("CLOUDSNEEKER_API_HOST"):
            values[key] = values[key].replace(dotenv["CLOUDSNEEKER_API_HOST"], ctx["api_host"])
    return values


def volumes() -> list[dict]:
    return [
        {"name": name, "storageType": "AzureFile", "storageName": name, "mountOptions": MOUNT_OPTIONS}
        for name in ("output", "vulndb")
    ]


def mounts() -> list[dict]:
    return [
        {"volumeName": "output", "mountPath": OUTPUT_DIR},
        {"volumeName": "vulndb", "mountPath": VULN_DB_DIR},
    ]


def app(ctx, name, image, *, cpu, memory, env, secrets, command=None, args=None,
        ingress=None, min_replicas=1, max_replicas=1, probes=None, with_volumes=True):
    container = {
        "name": name,
        "image": image,
        "env": env,
        "resources": {"cpu": cpu, "memory": memory},
    }
    if command:
        container["command"] = command
    if args:
        container["args"] = args
    if probes:
        container["probes"] = probes
    if with_volumes:
        container["volumeMounts"] = mounts()
    configuration = {
        "activeRevisionsMode": "Single",
        "secrets": secrets,
        "registries": [{"server": ctx["acr_server"], "identity": ctx["identity_id"]}],
    }
    if ingress:
        configuration["ingress"] = ingress
    return {
        "location": ctx["location"],
        "identity": {"type": "UserAssigned", "userAssignedIdentities": {ctx["identity_id"]: {}}},
        "properties": {
            "managedEnvironmentId": ctx["environment_id"],
            "workloadProfileName": "Consumption",
            "configuration": configuration,
            "template": {
                "containers": [container],
                "scale": {"minReplicas": min_replicas, "maxReplicas": max_replicas},
                "volumes": volumes() if with_volumes else [],
            },
        },
    }


def tcp(port: int) -> dict:
    return {"external": False, "transport": "tcp", "targetPort": port, "exposedPort": port}


def https(port: int) -> dict:
    return {"external": True, "transport": "auto", "targetPort": port, "allowInsecure": False}


def build(dotenv: dict[str, str], ctx: dict, tag: str) -> dict[str, dict]:
    api_image = f"{ctx['acr_server']}/cloudsneeker/api:{tag}"
    env, secrets = env_block(backend_env(dotenv, ctx))
    worker_env = env + [{"name": "DJANGO_APP_COMPONENT", "value": "worker"}]
    specs = {
        "cloudsneeker-api": app(
            ctx, "api", api_image, cpu=1.0, memory="2Gi", env=env, secrets=secrets,
            command=["/home/prowler/docker-entrypoint.sh"], args=["prod"],
            ingress=https(8080), min_replicas=1, max_replicas=3,
            probes=[
                {"type": "Startup", "httpGet": {"path": "/health/live", "port": 8080},
                 "periodSeconds": 10, "failureThreshold": 60},
                {"type": "Liveness", "httpGet": {"path": "/health/live", "port": 8080},
                 "periodSeconds": 30, "failureThreshold": 3},
            ],
        ),
        # Beat runs inside this worker, so it must stay at exactly one replica.
        "cloudsneeker-worker-light": app(
            ctx, "worker-light", api_image, cpu=0.75, memory="1.5Gi", env=worker_env,
            secrets=secrets,
            command=CELERY + ["-B", "-S", "django_celery_beat.schedulers:DatabaseScheduler",
                              "-n", "light@%h", "-l", "info", "-Q", LIGHT_QUEUES, "-E",
                              "--concurrency", "2", "--max-tasks-per-child", "20"],
        ),
        "cloudsneeker-mcp": app(
            ctx, "mcp", f"{ctx['acr_server']}/cloudsneeker/mcp:{tag}", cpu=0.5, memory="1Gi",
            env=env + [{"name": "PROWLER_MCP_TRANSPORT_MODE", "value": "http"}],
            secrets=secrets, args=["uvicorn", "--host", "0.0.0.0", "--port", "8000"],
            ingress=https(8000), min_replicas=0, max_replicas=2, with_volumes=False,
        ),
        # shortcut: queued messages live in memory, so a Valkey restart drops
        # tasks not yet picked up (the stale-run sweep fails them after a day);
        # use a managed Redis if that becomes a problem.
        "cloudsneeker-valkey": app(
            ctx, "valkey", f"{ctx['acr_server']}/cloudsneeker/valkey:{VALKEY_TAG}", cpu=0.25,
            memory="0.5Gi", env=[], secrets=[],
            args=["valkey-server", "--save", ""],
            ingress=tcp(6379), with_volumes=False,
        ),
        # shortcut: Neo4j keeps its graphs on the container disk, so a restart
        # empties Attack Paths until the next AWS scan rebuilds them; move it to
        # a disk-backed host if customers rely on Attack Paths history.
        "cloudsneeker-neo4j": app(
            ctx, "neo4j", f"{ctx['acr_server']}/cloudsneeker/neo4j:{NEO4J_TAG}", cpu=1.0,
            memory="2Gi",
            env=[
                {"name": "NEO4J_AUTH", "secretRef": "neo4j-auth"},
                {"name": "NEO4J_dbms_max__databases", "value": dotenv.get("NEO4J_DBMS_MAX__DATABASES", "1000")},
                {"name": "NEO4J_server_memory_pagecache_size", "value": "512M"},
                {"name": "NEO4J_server_memory_heap_initial__size", "value": "768M"},
                {"name": "NEO4J_server_memory_heap_max__size", "value": "768M"},
                {"name": "NEO4J_PLUGINS", "value": dotenv.get("NEO4J_PLUGINS", '["apoc"]')},
                {"name": "NEO4J_dbms_security_procedures_allowlist", "value": "apoc.*"},
                {"name": "dbms.connector.bolt.listen_address", "value": "0.0.0.0:7687"},
            ],
            secrets=[{"name": "neo4j-auth",
                      "value": f"{dotenv.get('NEO4J_USER', 'neo4j')}/{dotenv.get('NEO4J_PASSWORD', '')}"}],
            ingress=tcp(7687), with_volumes=False,
        ),
    }

    job_env = worker_env + [
        {"name": "CLOUDSNEEKER_WORKER_ONE_SHOT", "value": "1"},
        {"name": "CLOUDSNEEKER_WORKER_IDLE_SECONDS", "value": "120"},
    ]
    rules = [
        {
            "name": f"{queue}-p{index}",
            "type": "redis",
            "metadata": {"address": "cloudsneeker-valkey:6379", "listName": f"{queue}{suffix}", "listLength": "1"},
        }
        for queue in HEAVY_QUEUES
        for index, suffix in enumerate(PRIORITY_SUFFIXES)
    ]
    specs["cloudsneeker-scan-job"] = {
        "location": ctx["location"],
        "identity": {"type": "UserAssigned", "userAssignedIdentities": {ctx["identity_id"]: {}}},
        "properties": {
            "environmentId": ctx["environment_id"],
            "workloadProfileName": "Consumption",
            "configuration": {
                "triggerType": "Event",
                # Longest scan in the last 14 days took 96 minutes.
                "replicaTimeout": 14400,
                "replicaRetryLimit": 0,
                "secrets": secrets,
                "registries": [{"server": ctx["acr_server"], "identity": ctx["identity_id"]}],
                "eventTriggerConfig": {
                    "parallelism": 1,
                    "replicaCompletionCount": 1,
                    "scale": {
                        "minExecutions": 0,
                        "maxExecutions": int(ctx.get("max_scan_jobs", 5)),
                        "pollingInterval": 30,
                        "rules": rules,
                    },
                },
            },
            "template": {
                "containers": [
                    {
                        "name": "scan",
                        "image": api_image,
                        "env": job_env,
                        "resources": {"cpu": 4.0, "memory": "8Gi"},
                        "command": CELERY + ["--pool", "solo", "--concurrency", "1",
                                             "--prefetch-multiplier", "1", "-n", "scan@%h",
                                             "-l", "info", "-Q", ",".join(HEAVY_QUEUES), "-E"],
                        "volumeMounts": mounts(),
                    }
                ],
                "volumes": volumes(),
            },
        },
    }
    return specs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--env", required=True, type=Path)
    parser.add_argument("--context", required=True, type=Path)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    ctx = json.loads(args.context.read_text(encoding="utf-8"))
    args.out.mkdir(parents=True, exist_ok=True)
    args.out.chmod(0o700)
    for name, spec in build(read_env(args.env), ctx, args.tag).items():
        path = args.out / f"{name}.json"
        path.write_text(json.dumps(spec, indent=2), encoding="utf-8")
        path.chmod(0o600)
        print(path)


if __name__ == "__main__":
    main()
