import hashlib, os
from pathlib import Path

def digest(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk)
    return h.hexdigest()

def walk(root):
    root=Path(root); result=[]
    for base,dirs,names in os.walk(root):
        dirs[:]=[d for d in dirs if d not in {'.git','.venv','node_modules'}]
        for name in names:
            p=Path(base)/name
            try:
                st=p.stat(); result.append((str(p),digest(p),st.st_mtime))
            except (OSError,PermissionError): continue
    return result
