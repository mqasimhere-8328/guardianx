import json, sqlite3
from contextlib import contextmanager
from ..config import DB_PATH

SCHEMA = '''
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, scan_type TEXT NOT NULL, scan_date TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, score INTEGER, status TEXT NOT NULL, summary TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, title TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL, description TEXT NOT NULL, evidence TEXT, recommendation TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, status TEXT NOT NULL DEFAULT 'New');
CREATE TABLE IF NOT EXISTS monitored_files(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, baseline_date TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, last_modified REAL, active INTEGER NOT NULL DEFAULT 1);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS process_events(id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id), process_name TEXT NOT NULL, process_id INTEGER, executable_path TEXT, risk_level TEXT, event_timestamp TEXT NOT NULL, detection_reason TEXT);
CREATE TABLE IF NOT EXISTS network_events(id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id), local_ip TEXT, remote_ip TEXT, local_port INTEGER, remote_port INTEGER, process_name TEXT, connection_state TEXT, event_timestamp TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS startup_applications(id INTEGER PRIMARY KEY, scan_id INTEGER NOT NULL REFERENCES scans(id), application_name TEXT NOT NULL, executable_path TEXT, publisher TEXT, risk_level TEXT, last_checked TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_alerts_date ON alerts(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_process_scan ON process_events(scan_id);
CREATE INDEX IF NOT EXISTS idx_network_scan ON network_events(scan_id);
'''

class Database:
    def __init__(self, path=DB_PATH):
        self.path = str(path)
        with self.connect() as db: db.executescript(SCHEMA)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            yield db
            db.commit()
        except Exception:
            db.rollback(); raise
        finally: db.close()

    def add_scan(self, kind, score, status, summary):
        with self.connect() as d:
            cur=d.execute('INSERT INTO scans(scan_type,score,status,summary) VALUES(?,?,?,?)',(kind,score,status,summary)); return cur.lastrowid
    def store_inventory(self, scan_id, result):
        stamp=result.get('finished') or result.get('started') or ''
        with self.connect() as d:
            d.executemany('INSERT INTO process_events(scan_id,process_name,process_id,executable_path,risk_level,event_timestamp,detection_reason) VALUES(?,?,?,?,?,?,?)',[(scan_id,p.get('name','Unknown'),p.get('pid'),p.get('path'),p.get('risk'),stamp,'; '.join(p.get('reasons',[]))) for p in result.get('processes',[])])
            d.executemany('INSERT INTO startup_applications(scan_id,application_name,executable_path,publisher,risk_level,last_checked) VALUES(?,?,?,?,?,?)',[(scan_id,a.get('name','Unknown'),a.get('command',''),a.get('publisher',''),a.get('risk','Review'),stamp) for a in result.get('startup',[])])
            for c in result.get('network',[]):
                def parse(endpoint):
                    if not endpoint or ':' not in endpoint:return ('',None)
                    ip,port=endpoint.rsplit(':',1)
                    try:return ip,int(port)
                    except ValueError:return endpoint,None
                local_ip,local_port=parse(c.get('local',''));remote_ip,remote_port=parse(c.get('remote',''))
                d.execute('INSERT INTO network_events(scan_id,local_ip,remote_ip,local_port,remote_port,process_name,connection_state,event_timestamp) VALUES(?,?,?,?,?,?,?,?)',(scan_id,local_ip,remote_ip,local_port,remote_port,c.get('process'),c.get('state'),stamp))
    def scans(self):
        with self.connect() as d: return [dict(x) for x in d.execute('SELECT * FROM scans ORDER BY id DESC LIMIT 100')]
    def add_alert(self, a):
        with self.connect() as d:
            existing=d.execute("SELECT id FROM alerts WHERE title=? AND category=? AND status='New' ORDER BY id DESC LIMIT 1",(a['title'],a['category'])).fetchone()
            if existing:return existing['id']
            return d.execute('INSERT INTO alerts(title,category,severity,description,evidence,recommendation) VALUES(?,?,?,?,?,?)',(a['title'],a['category'],a['severity'],a['description'],json.dumps(a.get('evidence',{})),a.get('recommendation','Review the finding.'))).lastrowid
    def alerts(self):
        with self.connect() as d: return [dict(x) for x in d.execute('SELECT * FROM alerts ORDER BY id DESC LIMIT 500')]
    def mark_alert(self, aid):
        with self.connect() as d: d.execute("UPDATE alerts SET status='Reviewed' WHERE id=?",(aid,))
    def set_setting(self,k,v):
        with self.connect() as d: d.execute('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(k,str(v)))
    def get_setting(self,k,default=''):
        with self.connect() as d:
            r=d.execute('SELECT value FROM settings WHERE key=?',(k,)).fetchone(); return r['value'] if r else default
    def files(self):
        with self.connect() as d: return [dict(x) for x in d.execute('SELECT * FROM monitored_files WHERE active=1 ORDER BY path')]
    def put_file(self,path,digest,mtime):
        with self.connect() as d: d.execute('INSERT INTO monitored_files(path,sha256,last_modified) VALUES(?,?,?) ON CONFLICT(path) DO UPDATE SET sha256=excluded.sha256,last_modified=excluded.last_modified,active=1',(path,digest,mtime))
    def deactivate_missing(self, paths):
        with self.connect() as d:
            if paths:
                marks=','.join('?'*len(paths)); d.execute(f'UPDATE monitored_files SET active=0 WHERE path NOT IN ({marks})',paths)
            else: d.execute('UPDATE monitored_files SET active=0')
