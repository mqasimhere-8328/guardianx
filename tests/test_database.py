from guardianx_app.core.database import Database

def test_scan_alert_and_deduplication(tmp_path):
    db=Database(tmp_path/'test.sqlite')
    scan_id=db.add_scan('Quick',75,'Complete','Attention required')
    db.store_inventory(scan_id,{'finished':'now','processes':[{'name':'sample','pid':42,'path':'C:/sample.exe','risk':'Low','reasons':[]}],'startup':[{'name':'Sample','command':'C:/sample.exe','risk':'Review'}]})
    alert={'title':'Firewall disabled','category':'Firewall','severity':'High','description':'Profile disabled'}
    first=db.add_alert(alert); second=db.add_alert(alert)
    assert first==second
    assert db.scans()[0]['score']==75
    assert len(db.alerts())==1
    with db.connect() as conn:
        assert conn.execute('SELECT process_name FROM process_events').fetchone()[0]=='sample'
        assert conn.execute('SELECT application_name FROM startup_applications').fetchone()[0]=='Sample'
    db.mark_alert(first)
    assert db.alerts()[0]['status']=='Reviewed'
