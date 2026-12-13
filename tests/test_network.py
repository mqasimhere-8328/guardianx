from types import SimpleNamespace
import psutil, pytest, socket
from guardianx_app.modules import network

def test_network_connection_rendered(monkeypatch):
    addr=SimpleNamespace(ip='10.0.0.2',port=5000)
    remote=SimpleNamespace(ip='8.8.8.8',port=443)
    connection=SimpleNamespace(pid=None,type=socket.SOCK_STREAM,laddr=addr,raddr=remote,status='ESTABLISHED')
    monkeypatch.setattr(network.psutil,'net_connections',lambda **kwargs:[connection])
    row=network.collect()[0]
    assert row['local']=='10.0.0.2:5000' and row['remote']=='8.8.8.8:443'
    assert row['state']=='ESTABLISHED'

def test_network_access_denied_is_not_treated_as_empty(monkeypatch):
    def denied(**kwargs):raise psutil.AccessDenied()
    monkeypatch.setattr(network.psutil,'net_connections',denied)
    with pytest.raises(PermissionError,match='unavailable'):
        network.collect()
