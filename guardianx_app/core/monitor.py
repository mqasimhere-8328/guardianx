import threading, time
from ..modules.processes import collect

class ProcessMonitor:
    def __init__(self, callback, interval=15): self.callback=callback; self.interval=interval; self.stop_event=threading.Event(); self.thread=None; self.seen=set()
    def start(self):
        if self.thread and self.thread.is_alive(): return
        try:self.seen={(p['pid'],p['name']) for p in collect()}
        except Exception:self.seen=set()
        self.stop_event.clear(); self.thread=threading.Thread(target=self._run,daemon=True); self.thread.start()
    def stop(self): self.stop_event.set()
    def _run(self):
        while not self.stop_event.is_set():
            try:
                now={(p['pid'],p['name']) for p in collect()}
                for pid,name in now-self.seen:self.callback({'title':f'Process started: {name}','category':'Monitoring','severity':'Informational','description':f'New process observed (PID {pid}).','evidence':{'pid':pid},'recommendation':'Review if this process start was expected.'})
                self.seen=now
            except Exception: pass
            self.stop_event.wait(self.interval)
