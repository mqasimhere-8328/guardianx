import sys, os, json, socket, platform, shutil
from pathlib import Path
from datetime import datetime
import psutil
from PySide6.QtCore import Qt, QThread, Signal, QTimer
from PySide6.QtWidgets import (QApplication,QMainWindow,QWidget,QHBoxLayout,QVBoxLayout,QLabel,QPushButton,QStackedWidget,QFrame,QTableWidget,QTableWidgetItem,QHeaderView,QProgressBar,QMessageBox,QFileDialog,QLineEdit,QFormLayout,QSpinBox)
from ..core.database import Database
from ..core.scanner import scan
from ..core.monitor import ProcessMonitor
from ..core.logging_setup import get_logger
from ..reports.pdf import create as create_pdf
from ..modules import processes,network,startup,software,security,files,suspicious_file_detector
from ..config import DB_PATH

STYLE='''QWidget{background:#0b1220;color:#e6edf7;font-family:Segoe UI} QFrame#card{background:#121e30;border:1px solid #24364d;border-radius:12px} QLabel#title{font-size:24px;font-weight:700} QLabel#muted{color:#91a4bd} QPushButton{background:#17324d;border:0;border-radius:7px;padding:9px 14px;color:#e8f5ff} QPushButton:hover{background:#1c5575} QTableWidget{background:#101a29;gridline-color:#26374b;border:1px solid #26374b} QHeaderView::section{background:#18283c;padding:7px;border:0;font-weight:600} QLineEdit,QSpinBox{background:#101a29;border:1px solid #2a4059;border-radius:5px;padding:7px}'''

class Worker(QThread):
    progress=Signal(int,str); done=Signal(dict); failed=Signal(str); cancelled=Signal()
    def __init__(self,kind):super().__init__();self.kind=kind
    def run(self):
        try:
            def report(n,s):
                if self.isInterruptionRequested():raise InterruptedError()
                self.progress.emit(n,s)
            self.done.emit(scan(self.kind,report))
        except InterruptedError:self.cancelled.emit()
        except Exception as e:self.failed.emit(str(e))

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__(); self.db=Database(); self.log=get_logger(); self.last_result=None;self.worker=None;self.monitor=ProcessMonitor(self.on_monitor_event);self.setWindowTitle('GuardianX | Personal Security Monitor');self.resize(1250,820);self.setMinimumSize(900,650)
        root=QWidget();outer=QHBoxLayout(root);outer.setContentsMargins(12,12,12,12);outer.setSpacing(12);self.setCentralWidget(root)
        side=QFrame();side.setObjectName('card');side.setFixedWidth(215);sv=QVBoxLayout(side);brand=QLabel('🛡  GUARDIANX');brand.setStyleSheet('font-size:18px;font-weight:700;color:#54d1e8;padding:12px');sv.addWidget(brand)
        self.stack=QStackedWidget(); self.pages={}
        nav=['Dashboard','Quick Scan','Full Scan','Processes','Network','Firewall','System Security','Startup','File Integrity','Software','Alerts','Reports','Settings','About']
        for name in nav:
            b=QPushButton(name);b.setCursor(Qt.PointingHandCursor);sv.addWidget(b);b.clicked.connect(lambda checked=False,n=name:self.show_page(n))
            page=QWidget();self.pages[name]=page;self.stack.addWidget(page)
        sv.addStretch();sv.addWidget(QLabel('Local read only checks',objectName='muted'));outer.addWidget(side);outer.addWidget(self.stack,1)
        self.build_dashboard();self.build_scan_pages();self.build_table_pages();self.build_files();self.build_reports();self.build_settings();self.build_about()
        self.show_page('Dashboard');self.refresh_timer=QTimer(self);self.refresh_timer.timeout.connect(self.refresh_dashboard);self.refresh_timer.start(6000)
        if self.db.get_setting('monitor_on_launch','false').lower()=='true':QTimer.singleShot(500,self.start_monitor)

    def frame(self,page,title,subtitle=None):
        lay=QVBoxLayout(self.pages[page]);lay.setContentsMargins(20,16,20,16);head=QHBoxLayout();label=QLabel(title);label.setObjectName('title');head.addWidget(label);head.addStretch();lay.addLayout(head)
        if subtitle:lab=QLabel(subtitle);lab.setObjectName('muted');lay.addWidget(lab)
        return lay
    def card(self,layout):
        f=QFrame();f.setObjectName('card');layout.addWidget(f);return QVBoxLayout(f)
    def button(self,layout,text,fn):
        b=QPushButton(text);b.clicked.connect(fn);layout.addWidget(b);return b
    def show_page(self,name):
        self.stack.setCurrentWidget(self.pages[name])
        if name in ('Processes','Network','Firewall','System Security','Startup','Software','Alerts'):self.load_table(name)
        if name=='Dashboard':self.refresh_dashboard()

    def build_dashboard(self):
        l=self.frame('Dashboard','Security overview','Local status from the most recent scan and current system telemetry.')
        row=QHBoxLayout();l.addLayout(row)
        self.score_label=QLabel('—');self.score_label.setStyleSheet('font-size:52px;font-weight:700;color:#54d1e8');self.score_status=QLabel('Run a scan to assess');
        c=self.card(row);c.addWidget(QLabel('SECURITY SCORE'));c.addWidget(self.score_label);c.addWidget(self.score_status)
        self.system_text=QLabel();self.system_text.setWordWrap(True);c=self.card(row);c.addWidget(QLabel('SYSTEM'));c.addWidget(self.system_text)
        self.stats=QLabel();c=self.card(row);c.addWidget(QLabel('ACTIVITY'));c.addWidget(self.stats)
        self.progress=QProgressBar();self.progress.setVisible(False);l.addWidget(self.progress);self.progress_text=QLabel('');l.addWidget(self.progress_text)
        actions=QHBoxLayout();l.addLayout(actions)
        for text,fn in [('Quick Security Scan',lambda:self.start_scan('Quick')),('Full Security Scan',lambda:self.start_scan('Full')),('Start Monitoring',self.start_monitor),('Stop Monitoring',self.stop_monitor),('View Report',lambda:self.show_page('Reports'))]:self.button(actions,text,fn)
        self.recent=QTableWidget(0,4);self.recent.setHorizontalHeaderLabels(['Time','Severity','Event','Status']);self.recent.horizontalHeader().setSectionResizeMode(2,QHeaderView.Stretch);l.addWidget(self.recent,1)
        self.refresh_dashboard()
    def refresh_dashboard(self):
        try:
            self.system_text.setText(f"{socket.gethostname()}\n{platform.platform()}\nUptime: {datetime.fromtimestamp(psutil.boot_time()).strftime('%Y-%m-%d %H:%M')}\nCPU {psutil.cpu_percent()}% · RAM {psutil.virtual_memory().percent}%\nFree disk {shutil.disk_usage(Path.home()).free/1024**3:.1f} GB")
            scans=self.db.scans();alerts=self.db.alerts()
            try:net_count=str(len(psutil.net_connections(kind='inet')))
            except Exception:net_count='unknown'
            try:net_status=f"{sum(info.isup for info in psutil.net_if_stats().values())} interface(s) up"
            except Exception:net_status='Unable to verify'
            self.stats.setText(f"Scans: {len(scans)}\nAlerts: {len(alerts)}\nCritical: {sum(a['severity']=='Critical' for a in alerts)}\nWarnings (High/Medium): {sum(a['severity'] in ('High','Medium') for a in alerts)}\nProcesses: {len(psutil.pids())}\nNetwork: {net_status} · {net_count} connections\nFiles baselined: {len(self.db.files())}")
            if scans:
                if scans[0]['score'] is not None:self.score_label.setText(str(scans[0]['score']));self.score_status.setText(scans[0]['summary'])
                else:self.score_label.setText('N/A');self.score_status.setText(scans[0]['summary'])
            self.recent.setRowCount(min(7,len(alerts)))
            for i,a in enumerate(alerts[:7]):
                for j,val in enumerate([a['created_at'],a['severity'],a['title'],a['status']]):self.recent.setItem(i,j,QTableWidgetItem(str(val)))
        except Exception as e:self.log.exception('Dashboard update failed: %s',e)

    def build_scan_pages(self):
        for name,kind in [('Quick Scan','Quick'),('Full Scan','Full')]:
            l=self.frame(name,f'{name} assessment','Checks are read only. Unavailable modules are reported as unknown.')
            self.button(l,f'Start {name}',lambda checked=False,k=kind:self.start_scan(k));self.button(l,'Cancel scan',lambda checked=False:self.cancel_scan())
            bar=QProgressBar();l.addWidget(bar);txt=QLabel('Idle');l.addWidget(txt);table=QTableWidget(0,4);table.setHorizontalHeaderLabels(['Severity','Category','Finding','Details']);table.horizontalHeader().setSectionResizeMode(3,QHeaderView.Stretch);l.addWidget(table,1)
            setattr(self,'scanbar_'+kind,bar);setattr(self,'scantext_'+kind,txt);setattr(self,'scantable_'+kind,table)
    def start_scan(self,kind):
        if self.worker and self.worker.isRunning():return
        self.worker=Worker(kind);self.worker.progress.connect(lambda n,s:self.scan_progress(kind,n,s));self.worker.done.connect(lambda r:self.scan_done(r));self.worker.failed.connect(lambda e:QMessageBox.critical(self,'Scan failed',e));self.worker.cancelled.connect(lambda:self.scan_cancelled(kind));self.worker.start()
        self.show_page(kind+' Scan')
    def scan_progress(self,kind,n,s):getattr(self,'scanbar_'+kind).setValue(n);getattr(self,'scantext_'+kind).setText(s);self.progress.setVisible(True);self.progress.setValue(n);self.progress_text.setText(s)
    def cancel_scan(self):
        if self.worker and self.worker.isRunning():self.worker.requestInterruption();self.progress_text.setText('Cancelling after current collection step…')
    def scan_cancelled(self,kind):
        getattr(self,'scantext_'+kind).setText('Cancelled safely between collection steps');self.progress_text.setText('Scan cancelled');self.progress.setVisible(False)
    def scan_done(self,r):
        self.last_result=r;summary='Unable to verify score' if r['score'] is None else ('Good' if r['score']>=80 else 'Attention required' if r['score']>=50 else 'Critical findings')
        coverage=r.get('coverage',{});verified=coverage.get('verified',0);total=coverage.get('total',0)
        if total and verified<total:summary=f"Partial assessment · {verified}/{total} security checks verified"
        elif total:summary=f"{summary} · {verified}/{total} security checks verified"
        self.report_label.setText(f"Latest {r['scan_type'].lower()} scan is ready for PDF export.")
        scan_id=self.db.add_scan(r['scan_type'],r['score'],'Complete',summary);self.db.store_inventory(scan_id,r)
        for a in r['alerts']:self.db.add_alert(a)
        self.progress.setVisible(False);self.scan_progress(r['scan_type'],100,'Complete');self.render_scan(r);self.refresh_dashboard()
    def render_scan(self,r):
        t=getattr(self,'scantable_'+r['scan_type']);t.setRowCount(len(r['alerts']))
        for i,a in enumerate(r['alerts']):
            vals=[a['severity'],a['category'],a['title'],a['description']]
            for j,v in enumerate(vals):t.setItem(i,j,QTableWidgetItem(str(v)))
        if r.get('errors'):getattr(self,'scantext_'+r['scan_type']).setText('Completed with unavailable checks: '+'; '.join(r['errors']))

    def build_table_pages(self):
        for name in ['Processes','Network','Firewall','System Security','Startup','Software','Alerts']:
            l=self.frame(name,name,'Live local inventory. Findings are rule based and should be reviewed in context.')
            if name=='Alerts':
                row=QHBoxLayout();l.addLayout(row);self.button(row,'Mark selected reviewed',self.review_alert);self.button(row,'Export CSV',self.export_alert_history)
            else:self.button(l,'Refresh',lambda checked=False,n=name:self.load_table(n))
            table=QTableWidget();table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeToContents);table.horizontalHeader().setStretchLastSection(True);l.addWidget(table,1);setattr(self,'table_'+name,table)
    def load_table(self,name):
        try:
            if name=='Processes':rows=processes.collect()
            elif name=='Network':rows=network.collect()
            elif name=='System Security':rows=security.collect().get('controls',[])
            elif name=='Firewall':
                f=security.collect()['firewall'];rows=f.get('profiles',[]) if f['available'] else [{'status':'Unable to verify','reason':f.get('reason')}]
            elif name=='Startup':rows=startup.collect()
            elif name=='Software':rows=software.collect()
            else:rows=self.db.alerts()
            if name=='System Security':cols=['name','current','expected','secure','recommendation']
            elif name=='Processes':cols=['pid','name','path','cpu','memory_mb','risk','reasons']
            elif name=='Network':cols=['protocol','local','remote','state','pid','process']
            elif name=='Firewall':cols=sorted(set(k for r in rows for k in r)) or ['status']
            elif name=='Startup':cols=['name','command','location','risk']
            elif name=='Software':cols=['name','version','publisher','assessment']
            else:cols=['id','created_at','severity','category','title','description','status','recommendation']
            t=getattr(self,'table_'+name);t.clear();t.setColumnCount(len(cols));t.setHorizontalHeaderLabels(cols);t.setRowCount(len(rows))
            for i,r in enumerate(rows):
                for j,k in enumerate(cols):
                    v=r.get(k,'');
                    if isinstance(v,(dict,list)):v=json.dumps(v,ensure_ascii=False)
                    t.setItem(i,j,QTableWidgetItem(str(v)))
            t.horizontalHeader().setSectionResizeMode(len(cols)-1,QHeaderView.Stretch)
        except Exception as e:
            self.log.exception('Table %s failed',name)
            if name=='Network':
                t=getattr(self,'table_'+name);t.clear();t.setColumnCount(2);t.setHorizontalHeaderLabels(['Status','Reason']);t.setRowCount(1);t.setItem(0,0,QTableWidgetItem('Unable to verify'));t.setItem(0,1,QTableWidgetItem(str(e)));t.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch)
            else:QMessageBox.warning(self,'Could not load view',str(e))
    def review_alert(self):
        t=self.table_Alerts;row=t.currentRow()
        if row>=0 and t.item(row,0):self.db.mark_alert(int(t.item(row,0).text()));self.load_table('Alerts');self.refresh_dashboard()
    def export_table(self,name):
        path,_=QFileDialog.getSaveFileName(self,'Export alerts','guardianx-alerts.csv','CSV (*.csv)')
        if not path:return
        import csv
        with open(path,'w',newline='',encoding='utf-8-sig') as f:
            w=csv.writer(f);t=self.table_Alerts;w.writerow([t.horizontalHeaderItem(i).text() for i in range(t.columnCount())]);
            for r in range(t.rowCount()):w.writerow([t.item(r,c).text() if t.item(r,c) else '' for c in range(t.columnCount())])
    def export_alert_history(self):
        self.load_table('Alerts');self.export_table('Alerts')

    def build_files(self):
        l=self.frame('File Integrity','File integrity','Select a directory to baseline or verify. File contents remain local; no files are changed.')
        self.path_input=QLineEdit();row=QHBoxLayout();row.addWidget(self.path_input);self.button(row,'Choose folder',self.choose_folder);l.addLayout(row)
        actions=QHBoxLayout();l.addLayout(actions);self.button(actions,'Create / refresh baseline',self.baseline);self.button(actions,'Verify integrity',self.verify_files);self.button(actions,'Inspect file indicators',self.inspect_files);self.button(actions,'Start monitoring',self.start_file_watch);self.button(actions,'Stop monitoring',self.stop_file_watch)
        self.file_watch=None;self.file_results=QTableWidget(0,4);self.file_results.setHorizontalHeaderLabels(['Status','Path','Expected SHA-256','Current SHA-256']);self.file_results.horizontalHeader().setSectionResizeMode(1,QHeaderView.Stretch);l.addWidget(self.file_results,1)
    def choose_folder(self):
        p=QFileDialog.getExistingDirectory(self,'Select folder to baseline');
        if p:self.path_input.setText(p)
    def baseline(self):
        root=self.path_input.text().strip()
        if not os.path.isdir(root):QMessageBox.warning(self,'Folder required','Choose an accessible folder first.');return
        rows=files.walk(root)
        for path,digest,mtime in rows:self.db.put_file(path,digest,mtime)
        self.show_file_rows([('Baselined',p,d,'') for p,d,m in rows]);QMessageBox.information(self,'Baseline created',f'{len(rows)} files hashed and stored locally.')
    def verify_files(self):
        root=os.path.abspath(self.path_input.text().strip())
        def inside(path):
            try:return os.path.commonpath([root,os.path.abspath(path)])==root
            except ValueError:return False
        baselines={r['path']:r['sha256'] for r in self.db.files() if inside(r['path'])}
        current={p:d for p,d,m in files.walk(root)} if os.path.isdir(root) else {}
        out=[]
        for p,d in current.items():
            expected=baselines.get(p);status='New' if expected is None else ('Unchanged' if expected==d else 'Modified');out.append((status,p,expected or '',d))
            if status in ('New','Modified'):self.db.add_alert({'title':f'File {status.lower()}: {Path(p).name}','category':'File integrity','severity':'Medium','description':f'Monitored file is {status.lower()} compared to baseline.','evidence':{'path':p,'expected':expected,'current':d},'recommendation':'Confirm whether this file change was authorized.'})
        for p,d in baselines.items():
            if p not in current:out.append(('Deleted',p,d,''));self.db.add_alert({'title':f'Baselined file missing: {Path(p).name}','category':'File integrity','severity':'Medium','description':'A baselined file was not found during verification.','evidence':{'path':p},'recommendation':'Confirm whether the file was intentionally moved or deleted.'})
        self.show_file_rows(out);self.refresh_dashboard()
    def show_file_rows(self,rows):
        self.file_results.setRowCount(len(rows))
        for i,row in enumerate(rows):
            for j,v in enumerate(row):self.file_results.setItem(i,j,QTableWidgetItem(str(v)))
    def inspect_files(self):
        root=self.path_input.text().strip()
        try:
            found=suspicious_file_detector.inspect(root);rows=[('Review indicator',x['path'],'',x['sha256']) for x in found];self.show_file_rows(rows)
            if not found:QMessageBox.information(self,'File review','No configured file indicators were found. This heuristic check is not a malware scan.')
        except Exception as e:QMessageBox.warning(self,'Could not inspect target',str(e))
    def start_file_watch(self):
        from watchdog.observers import Observer
        from watchdog.events import FileSystemEventHandler
        root=self.path_input.text().strip()
        if not os.path.isdir(root):QMessageBox.warning(self,'Folder required','Choose an accessible folder first.');return
        if self.file_watch:return
        window=self
        class H(FileSystemEventHandler):
            def on_any_event(self,e):
                if e.is_directory:return
                window.db.add_alert({'title':f'File event: {e.event_type}','category':'File integrity','severity':'Medium','description':f'{e.event_type.title()} event observed in a monitored directory.','evidence':{'path':e.src_path},'recommendation':'Verify whether this file activity was authorized.'})
                window.refresh_dashboard()
        self.file_watch=Observer();self.file_watch.schedule(H(),root,recursive=True);self.file_watch.start();QMessageBox.information(self,'Monitoring started','Directory events will be observed while GuardianX is open.')
    def stop_file_watch(self):
        if self.file_watch:self.file_watch.stop();self.file_watch.join(timeout=2);self.file_watch=None

    def build_reports(self):
        l=self.frame('Reports','Security reports','Generate a PDF from the latest completed scan.')
        self.report_label=QLabel('No scan available yet.');l.addWidget(self.report_label);self.button(l,'Save PDF report',self.save_report);self.button(l,'Export alert history CSV',self.export_alert_history)
    def save_report(self):
        if not self.last_result:
            scans=self.db.scans()
            if not scans:QMessageBox.information(self,'No scan','Run a scan before creating a report.');return
            QMessageBox.information(self,'Report unavailable','The latest scan detail is not in memory. Run a new scan to generate a detailed report.');return
        path,_=QFileDialog.getSaveFileName(self,'Save report',str(Path(self.db.get_setting('report_dir',str(Path.home()/'Documents')))/'GuardianX-report.pdf'),'PDF (*.pdf)')
        if path:
            try:create_pdf(path,self.last_result);QMessageBox.information(self,'Report saved',path)
            except Exception as e:QMessageBox.critical(self,'Report failed',str(e))

    def build_settings(self):
        l=self.frame('Settings','Settings','Basic local preferences. API secrets are not collected or saved.')
        form=QFormLayout();l.addLayout(form);self.interval=QSpinBox();self.interval.setRange(5,3600);self.interval.setValue(int(self.db.get_setting('monitor_interval','15')));form.addRow('Monitoring interval (seconds)',self.interval)
        self.autostart=QLineEdit(self.db.get_setting('monitor_on_launch','false'));form.addRow('Monitor on app launch (true/false)',self.autostart)
        self.report_dir=QLineEdit(self.db.get_setting('report_dir',str(Path.home()/'Documents')));form.addRow('Report export directory',self.report_dir)
        self.button(l,'Save settings',self.save_settings);self.button(l,'Open local data folder',lambda:os.startfile(str(DB_PATH.parent)))
    def save_settings(self):
        self.db.set_setting('monitor_interval',self.interval.value());self.db.set_setting('monitor_on_launch',self.autostart.text().strip().lower()=='true');self.db.set_setting('report_dir',self.report_dir.text().strip());QMessageBox.information(self,'Settings saved','Preferences saved locally.')
    def build_about(self):
        l=self.frame('About','GuardianX','Personal Cybersecurity & Threat Monitoring System')
        for line in ['Version 1.0 · Read only local assessment','Signals are rule based; unknown is not treated as safe or malicious.','No file uploads, process termination, or firewall changes.','Data location: '+str(DB_PATH.parent)]:x=QLabel(line);x.setWordWrap(True);l.addWidget(x)
    def start_monitor(self):
        self.monitor.interval=int(self.db.get_setting('monitor_interval','15'));self.monitor.start();QMessageBox.information(self,'Monitoring','Process start monitoring is active while GuardianX remains open.')
    def stop_monitor(self):self.monitor.stop();QMessageBox.information(self,'Monitoring','Process monitoring stopped.')
    def on_monitor_event(self,a):
        try:self.db.add_alert(a)
        except Exception as e:self.log.exception('Could not persist monitoring event: %s',e)
    def closeEvent(self,event):
        self.monitor.stop()
        if self.file_watch:self.file_watch.stop();self.file_watch.join(timeout=2)
        event.accept()

def run():
    app=QApplication(sys.argv);app.setStyleSheet(STYLE);w=MainWindow();w.show();sys.exit(app.exec())
