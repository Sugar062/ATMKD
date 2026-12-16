"""Keep simulated adapter health out of other tests and the user's diagnostics."""
import pytest

@pytest.fixture(autouse=True)
def isolated_adapter_health(tmp_path,monkeypatch):
    from collector import recovery, linux
    monkeypatch.setattr(linux,"_recent_targets",{})
    monkeypatch.setenv('XDG_STATE_HOME',str(tmp_path/'adapter-state'))
    monkeypatch.setattr(recovery,'_degraded',set())
    monkeypatch.setattr(recovery,'_health_loaded',set())
