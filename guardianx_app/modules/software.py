import platform

def collect():
    if platform.system()!='Windows': return []
    try:
        import winreg
        rows=[]
        for hive in (winreg.HKEY_LOCAL_MACHINE,winreg.HKEY_CURRENT_USER):
            for view in (winreg.KEY_WOW64_64KEY,winreg.KEY_WOW64_32KEY):
                try: root=winreg.OpenKey(hive,r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',0,winreg.KEY_READ|view)
                except OSError: continue
                with root:
                    for i in range(winreg.QueryInfoKey(root)[0]):
                        try:
                            sub=winreg.OpenKey(root,winreg.EnumKey(root,i))
                            with sub:
                                def val(k):
                                    try:return winreg.QueryValueEx(sub,k)[0]
                                    except OSError:return ''
                                name=val('DisplayName')
                                if name and not val('SystemComponent'): rows.append({'name':name,'version':val('DisplayVersion'),'publisher':val('Publisher'),'source':'Windows uninstall registry','assessment':'Requires review; no vulnerability feed configured'})
                        except OSError: pass
        return sorted({r['name']:r for r in rows}.values(),key=lambda r:r['name'].lower())
    except Exception:return []
