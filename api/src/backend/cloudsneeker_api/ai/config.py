"""Read ``ai_models.yaml``: tiers, fallback, per-provider models and prices."""

from __future__ import annotations

from decimal import Decimal
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

CONFIG_PATH = Path(__file__).with_name("ai_models.yaml")
TIERS = ("fast", "standard", "advanced")


@lru_cache(maxsize=1)
def load(path: str = str(CONFIG_PATH)) -> dict[str, Any]:
    """Load and check the routing file once per process.

    Raises:
        ValueError: When a tier, fallback or limit is missing or unknown.
    """
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    tiers = data.get("tiers") or {}
    if set(tiers) != set(TIERS):
        raise ValueError(f"ai_models.yaml must define exactly the tiers {TIERS}")
    for source, target in (data.get("fallback") or {}).items():
        if source not in TIERS or target not in TIERS:
            raise ValueError(f"Unknown fallback tier {source} -> {target}")
    limits = data.get("limits") or {}
    if not limits.get("max_steps") or not limits.get("max_seconds"):
        raise ValueError("ai_models.yaml must set limits.max_steps and max_seconds")
    return data


def max_tokens(tier: str) -> int:
    """Output token cap for ``tier``."""
    return int(load()["tiers"][tier]["max_tokens"])


def models_for(provider_type: str, tier: str, tenant_default: str) -> list[str]:
    """Models to try in order: the tier's model, its fallbacks, else the tenant default.

    Duplicates are dropped, so a tenant key with no configured models gets one
    attempt with its own default model.
    """
    data = load()
    by_tier = (data.get("models") or {}).get(provider_type) or {}
    chain: list[str] = []
    current: str | None = tier
    while current and current not in chain:
        chain.append(current)
        current = (data.get("fallback") or {}).get(current)
    candidates = [by_tier.get(name) or tenant_default for name in chain]
    return [
        model
        for i, model in enumerate(candidates)
        if model and model not in candidates[:i]
    ]


def cost_usd(model: str, tokens_in: int, tokens_out: int) -> Decimal | None:
    """Cost of one call, or ``None`` when the model has no price."""
    price = (load().get("prices") or {}).get(model)
    if not price:
        return None
    per_token = Decimal(1_000_000)
    return (
        Decimal(str(price["input_per_mtok"])) * tokens_in
        + Decimal(str(price["output_per_mtok"])) * tokens_out
    ) / per_token


def limits() -> dict[str, int]:
    """Platform step and wall-time limits for one run."""
    raw = load()["limits"]
    return {"max_steps": int(raw["max_steps"]), "max_seconds": int(raw["max_seconds"])}
