"""Deployment switch for Attack Paths (Neo4j graph ingestion)."""

import os

OFF_VALUES = ("0", "false", "no", "off")


def attack_paths_enabled() -> bool:
    """False when ``CLOUDSNEEKER_ATTACK_PATHS_ENABLED`` turns the feature off.

    Scans then stop queuing graph ingestion. Neo4j is still required: the API
    waits for it, and the Attack Paths pages and cleanup jobs use it.
    """
    value = os.environ.get("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "true")
    return value.strip().lower() not in OFF_VALUES
