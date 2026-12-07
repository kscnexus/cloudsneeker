"""Attack Paths can be switched off so a deployment can run without Neo4j."""

import pytest
from tasks.jobs.attack_paths.config import is_provider_available


class TestAttackPathsSwitch:
    def test_enabled_by_default(self, monkeypatch):
        monkeypatch.delenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", raising=False)

        assert is_provider_available("aws") is True

    @pytest.mark.parametrize("value", ["false", "0", "off", "no", " FALSE "])
    def test_switched_off(self, monkeypatch, value):
        monkeypatch.setenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", value)

        assert is_provider_available("aws") is False

    def test_unknown_provider_stays_unavailable(self, monkeypatch):
        monkeypatch.setenv("CLOUDSNEEKER_ATTACK_PATHS_ENABLED", "true")

        assert is_provider_available("not-a-provider") is False
