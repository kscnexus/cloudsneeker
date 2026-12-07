"""Deployment switch for Attack Paths (Neo4j graph ingestion)."""

import os

OFF_VALUES = ("0", "false", "no", "off")


def attack_paths_enabled() -> bool:
    """False when ``CLOUDSNEEKER_ATTACK_PATHS_ENABLED`` turns the feature off.

    A deployment without Neo4j sets it to ``false`` so scans never queue a
    graph ingestion that cannot connect.
    """
    value = os.environ.get("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "true")
    return value.strip().lower() not in OFF_VALUES
