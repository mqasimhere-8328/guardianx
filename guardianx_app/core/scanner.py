from datetime import datetime, timezone
from ..modules import security, processes, network, startup, software
from .risk import calculate

def scan(kind, progress=lambda *_:None):
    full=kind=='Full'
    results={'scan_type':kind,'started':datetime.now(timezone.utc).isoformat(),'security':None,'processes':[],'network':[],'startup':[],'software':[],'categories':[],'alerts':[]}
    tasks=[('Security configuration',lambda:security.collect()),('Processes',lambda:processes.collect()),('Startup applications',lambda:startup.collect())]
    if full: tasks += [('Network connections',lambda:network.collect()),('Installed software',lambda:software.collect())]
    for i,(name,fn) in enumerate(tasks):
        progress(int(i*100/len(tasks)),name)
        try:
            val=fn()
            if name=='Security configuration':results['security']=val
            elif name=='Processes':results['processes']=val
            elif name=='Startup applications':results['startup']=val
            elif name=='Network connections':results['network']=val
            else:results['software']=val
        except Exception: results.setdefault('errors',[]).append(f'{name}: Unable to verify due to permissions or unavailable Windows APIs.')
    score,cats=calculate(results['security'] or {},results['processes']); results['score']=score; results['categories']=cats
    sec=results['security'] or {}; fw=sec.get('firewall',{});defender=sec.get('defender',{});controls=sec.get('controls',[])
    firewall_checks=len(fw.get('profiles',[])) if fw.get('available') else 0
    defender_checks=sum(k in defender for k in ('AntivirusEnabled','RealTimeProtectionEnabled')) if defender.get('available') else 0
    control_checks=sum(c.get('secure') is not None for c in controls)
    results['coverage']={'verified':firewall_checks+defender_checks+control_checks,'total':3+2+len(controls)}
    if fw.get('available'):
        for p in fw['profiles']:
            if not p['enabled']:
                results['alerts'].append({'title':f"Firewall disabled: {p['name']}",'category':'Firewall','severity':'High','description':f"Windows Firewall reports the {p['name']} profile disabled.",'evidence':p,'recommendation':'Review Windows Firewall settings and enable the profile if appropriate.'})
    if defender.get('available') and (str(defender.get('AntivirusEnabled')).lower()!='true' or str(defender.get('RealTimeProtectionEnabled')).lower()!='true'):
        results['alerts'].append({'title':'Antivirus protection needs review','category':'System security','severity':'High','description':'Windows Defender status reports antivirus or real-time protection disabled.','evidence':defender,'recommendation':'Review Windows Security and confirm protection is enabled.'})
    for control in sec.get('controls',[]):
        if control.get('secure') is False:
            results['alerts'].append({'title':f"Security setting requires review: {control['name']}",'category':'System security','severity':'Medium','description':f"{control['name']} is {control['current']}; expected check: {control['expected']}.",'evidence':control,'recommendation':control['recommendation']})
    for p in results['processes']:
        if p['risk']=='Medium': results['alerts'].append({'title':f"Process requires review: {p['name']}",'category':'Process','severity':'Medium','description':'; '.join(p['reasons']),'evidence':p,'recommendation':'Verify the executable path and whether the observed resource use is expected.'})
    results['finished']=datetime.now(timezone.utc).isoformat(); progress(100,'Complete')
    return results
