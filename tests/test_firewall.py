import json
from guardianx_app.modules import firewall

def test_firewall_profiles_parsed(monkeypatch):
    class Result: returncode=0;stdout=json.dumps([{'Name':'Private','Enabled':True,'DefaultInboundAction':'Block','DefaultOutboundAction':'Allow'}]);stderr=''
    monkeypatch.setattr(firewall.platform,'system',lambda:'Windows')
    monkeypatch.setattr(firewall.subprocess,'run',lambda *a,**k:Result())
    result=firewall.collect()
    assert result['available'] and result['profiles'][0]['enabled']

def test_firewall_failure_is_unknown(monkeypatch):
    monkeypatch.setattr(firewall.platform,'system',lambda:'Windows')
    def fail(*a,**k):raise TimeoutError('timed out')
    monkeypatch.setattr(firewall.subprocess,'run',fail)
    result=firewall.collect()
    assert not result['available'] and 'timed out' in result['reason']
