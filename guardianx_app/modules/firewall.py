import subprocess, json, platform

def collect():
    if platform.system()!='Windows': return {'available':False,'reason':'Windows-only check','profiles':[]}
    script="Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress"
    try:
        p=subprocess.run(['powershell','-NoProfile','-NonInteractive','-Command',script],capture_output=True,text=True,timeout=12,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        if p.returncode: return {'available':False,'reason':'Firewall status unavailable due to Windows cmdlet or permission limits.','profiles':[]}
        raw=json.loads(p.stdout.strip()); raw=raw if isinstance(raw,list) else [raw]
        profiles=[{'name':x.get('Name'),'enabled':str(x.get('Enabled')).lower()=='true','inbound':x.get('DefaultInboundAction'),'outbound':x.get('DefaultOutboundAction')} for x in raw]
        return {'available':bool(profiles),'profiles':profiles,'reason':''}
    except (subprocess.TimeoutExpired,TimeoutError): return {'available':False,'reason':'Firewall status query timed out.','profiles':[]}
    except Exception: return {'available':False,'reason':'Firewall status unavailable due to Windows cmdlet or permission limits.','profiles':[]}
