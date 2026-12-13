from guardianx_app.core.risk import calculate, label

def test_unknown_security_checks_do_not_create_score():
    score,cats=calculate({'firewall':{'available':False},'defender':{'available':False}},[])
    assert score is None
    assert label(score)=='Insufficient data'

def test_disabled_firewall_reduces_transparent_score():
    security={'firewall':{'available':True,'profiles':[{'name':'Public','enabled':False}]},'defender':{'available':False}}
    score,cats=calculate(security,[])
    assert score==43
    assert cats[0]['detail']=='1 disabled profiles'

def test_enabled_firewall_score():
    security={'firewall':{'available':True,'profiles':[{'name':'Private','enabled':True}]},'defender':{'available':False}}
    assert calculate(security,[])[0]==100

def test_system_configuration_uses_only_verified_controls():
    security={'firewall':{'available':False},'defender':{'available':False},'controls':[{'name':'UAC','secure':True},{'name':'BitLocker','secure':None}]}
    score,cats=calculate(security,[])
    assert score==100
    assert any(c['category']=='System configuration' and c['score']==100 for c in cats)
