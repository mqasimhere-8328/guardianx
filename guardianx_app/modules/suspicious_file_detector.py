import os
from pathlib import Path
from .files import digest

REVIEW_EXTENSIONS={'.bat','.cmd','.com','.hta','.js','.jse','.lnk','.msi','.ps1','.scr','.vbe','.vbs'}

def inspect(target):
    root=Path(target); candidates=[]
    if root.is_file():paths=[root]
    elif root.is_dir():
        paths=[]
        for base,dirs,names in os.walk(root):
            dirs[:]=[d for d in dirs if d not in {'.git','.venv','node_modules'}]
            paths.extend(Path(base)/name for name in names)
    else:raise FileNotFoundError('Choose an accessible file or folder.')
    for path in paths:
        reasons=[]
        if path.suffix.lower() in REVIEW_EXTENSIONS:reasons.append(f'Extension {path.suffix.lower()} can be used by executable or script content')
        lowered=str(path).lower()
        if '\\temp\\' in lowered or '\\downloads\\' in lowered or '/tmp/' in lowered or '/downloads/' in lowered:reasons.append('File is in a temporary or download location')
        if not reasons:continue
        try:
            st=path.stat();sha=digest(path)
            candidates.append({'name':path.name,'path':str(path),'size':st.st_size,'modified':st.st_mtime,'sha256':sha,'risk':'Review','reasons':'; '.join(reasons),'assessment':'Heuristic indicator only; this is not a malware verdict'})
        except (OSError,PermissionError):continue
    return candidates
