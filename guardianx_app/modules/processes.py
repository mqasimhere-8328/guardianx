import os, tempfile, psutil

def collect():
    rows=[]
    temp=os.path.normcase(tempfile.gettempdir())
    for p in psutil.process_iter(['pid','name','exe','username','memory_info','create_time']):
        try:
            x=p.info; path=x.get('exe') or ''; reasons=[]
            if path and os.path.normcase(path).startswith(temp): reasons.append('Executable is running from a temporary directory')
            try: cpu=p.cpu_percent(None)
            except Exception: cpu=0
            mem=(x.get('memory_info').rss/1048576) if x.get('memory_info') else 0
            if (x.get('name') or '').lower()!='system idle process' and cpu>=80: reasons.append(f'High CPU use observed ({cpu:.0f}%)')
            if mem>=1024: reasons.append(f'High memory use observed ({mem:.0f} MiB)')
            rows.append({'pid':x['pid'],'name':x.get('name') or 'Unknown','path':path,'user':x.get('username') or '', 'cpu':cpu,'memory_mb':mem,'started':x.get('create_time'),'risk':'Medium' if reasons else 'Low','reasons':reasons})
        except (psutil.NoSuchProcess,psutil.AccessDenied,psutil.ZombieProcess): continue
    return rows
