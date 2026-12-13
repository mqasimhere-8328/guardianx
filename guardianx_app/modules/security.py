import platform, subprocess, json
from . import firewall

def _powershell_json(script):
    p=subprocess.run(['powershell','-NoProfile','-NonInteractive','-Command',script],capture_output=True,text=True,timeout=15,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    if p.returncode:raise RuntimeError('Windows query unavailable due to command or permission limits.')
    try:return json.loads(p.stdout.strip())
    except (ValueError,TypeError):raise RuntimeError('Windows query returned no usable status.') from None

def collect():
    data={'platform':platform.platform(),'firewall':firewall.collect(),'defender':{'available':False,'reason':'Windows Security Center query unavailable'},'controls':[]}
    if platform.system()=='Windows':
        try:
            s="Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureLastUpdated | ConvertTo-Json -Compress"
            x=_powershell_json(s);data['defender']={'available':True,**x}
        except Exception:data['defender']['reason']='Windows Defender status is unavailable due to command or permission limits.'
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System') as key:
                enabled=winreg.QueryValueEx(key,'EnableLUA')[0]==1
            data['controls'].append({'name':'User Account Control','current':'Enabled' if enabled else 'Disabled','expected':'Enabled','secure':enabled,'recommendation':'Review User Account Control settings in Windows.'})
        except Exception:data['controls'].append({'name':'User Account Control','current':'Unable to verify','expected':'Enabled','secure':None,'recommendation':'Check User Account Control in Windows settings.'})
        try:
            x=_powershell_json("Get-CimInstance Win32_Service -Filter \"Name='wuauserv'\" | Select-Object State,StartMode | ConvertTo-Json -Compress")
            enabled=str(x.get('StartMode','')).lower()!='disabled'
            data['controls'].append({'name':'Windows Update service','current':f"{x.get('State','Unknown')} / {x.get('StartMode','Unknown')}",'expected':'Service not disabled','secure':enabled,'recommendation':'Review Windows Update settings and install updates through Windows Update.'})
        except Exception:data['controls'].append({'name':'Windows Update service','current':'Unable to verify','expected':'Service not disabled','secure':None,'recommendation':'Review Windows Update settings and service status in Windows.'})
        try:
            x=_powershell_json("Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object MountPoint,ProtectionStatus | ConvertTo-Json -Compress")
            enabled=str(x.get('ProtectionStatus','')).lower() in ('on','1')
            data['controls'].append({'name':'System drive encryption','current':str(x.get('ProtectionStatus','Unknown')),'expected':'Protection on where supported','secure':enabled,'recommendation':'Review BitLocker protection if available and appropriate for this device.'})
        except Exception:data['controls'].append({'name':'System drive encryption','current':'Unable to verify','expected':'Protection on where supported','secure':None,'recommendation':'Check device encryption availability in Windows Security settings.'})
    return data
