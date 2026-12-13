from guardianx_app.modules import startup

def test_non_windows_startup_collector_is_empty(monkeypatch):
    monkeypatch.setattr(startup.platform,'system',lambda:'Linux')
    assert startup.collect()==[]
