import os, platform

def collect():
    if platform.system()!='Windows': return []
    rows=[]
    try:
        import winreg
        for hive,label in [(winreg.HKEY_CURRENT_USER,'HKCU'),(winreg.HKEY_LOCAL_MACHINE,'HKLM')]:
            for keyname in [r'Software\Microsoft\Windows\CurrentVersion\Run',r'Software\Microsoft\Windows\CurrentVersion\RunOnce']:
                try:
                    with winreg.OpenKey(hive,keyname) as key:
                        for i in range(winreg.QueryInfoKey(key)[1]):
                            name,value,_=winreg.EnumValue(key,i); rows.append({'name':name,'command':value,'location':f'{label}\\{keyname}','risk':'Review'})
                except OSError: pass
    except Exception: pass
    for folder in [os.path.expandvars(r'%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup'),os.path.expandvars(r'%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup')]:
        try:
            for name in os.listdir(folder): rows.append({'name':name,'command':os.path.join(folder,name),'location':folder,'risk':'Review'})
        except OSError: pass
    return rows
