from guardianx_app.modules import processes

class FakeProc:
    def __init__(self,info,cpu=0):self.info=info;self.cpu=cpu
    def cpu_percent(self,*a):return self.cpu

def test_temp_path_is_flagged(monkeypatch,tmp_path):
    monkeypatch.setattr(processes.tempfile,'gettempdir',lambda:str(tmp_path))
    fake=FakeProc({'pid':50,'name':'sample.exe','exe':str(tmp_path/'sample.exe'),'username':'user','memory_info':None,'create_time':1})
    monkeypatch.setattr(processes.psutil,'process_iter',lambda *a,**k:[fake])
    result=processes.collect()[0]
    assert result['risk']=='Medium' and any('temporary' in x for x in result['reasons'])

def test_idle_process_not_flagged_for_cpu(monkeypatch):
    fake=FakeProc({'pid':0,'name':'System Idle Process','exe':'','username':'','memory_info':None,'create_time':1},99)
    monkeypatch.setattr(processes.psutil,'process_iter',lambda *a,**k:[fake])
    assert processes.collect()[0]['risk']=='Low'
