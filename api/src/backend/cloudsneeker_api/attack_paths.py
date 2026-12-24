"""Deployment controls for the optional graph service."""

import os

OFF_VALUES = ("0", "false", "no", "off")
GRAPH_SCHEDULES = frozenset(
    {
        "attack-paths-cleanup-stale-scans",
        "attack-paths-reap-orphaned-tmp-databases",
    }
)


def attack_paths_enabled() -> bool:
    """Keep full deployments enabled unless the operator explicitly opts out."""
    value = os.environ.get("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "true")
    return value.strip().lower() not in OFF_VALUES


def graph_connection(read):
    """Only a graph-enabled deployment needs database credentials."""
    if not attack_paths_enabled():
        return {}
    return {
        field: read(f"NEO4J_{field}") for field in ("HOST", "PORT", "USER", "PASSWORD")
    }


def enabled_schedule(entries):
    """Filter the in-memory beat schedule without changing any stored jobs."""
    if attack_paths_enabled():
        return entries
    return {
        key: entry for key, entry in entries.items() if entry.task not in GRAPH_SCHEDULES
    }


class GraphCleanupUnavailable(RuntimeError):
    """A destructive lifecycle job requires the full deployment."""


def require_graph_cleanup(error: type[Exception] = GraphCleanupUnavailable) -> None:
    """Reject deletion before any mutation if graph cleanup cannot run."""
    if not attack_paths_enabled():
        raise error(
            "Deletion requires graph cleanup. Restore the full stack with the "
            "original graph storage, verify readiness and retry."
        )
