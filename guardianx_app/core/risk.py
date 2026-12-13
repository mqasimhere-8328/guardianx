def calculate(security, processes):
    # Weighted only across checks that returned evidence; unknown checks are excluded.
    cats=[]
    fw=security.get('firewall',{})
    if fw.get('available'):
        profiles=fw['profiles']; bad=[p['name'] for p in profiles if not p['enabled']]
        cats.append(('Firewall',20,0 if bad else 100, f'{len(bad)} disabled profiles' if bad else 'All reported profiles enabled'))
    av=security.get('defender',{})
    if av.get('available') and 'AntivirusEnabled' in av:
        ok=str(av['AntivirusEnabled']).lower()=='true' and str(av.get('RealTimeProtectionEnabled')).lower()=='true'
        cats.append(('Antivirus',20,100 if ok else 0,'Protection enabled' if ok else 'Antivirus or real-time protection disabled'))
    controls=[c for c in security.get('controls',[]) if c.get('secure') is not None]
    if controls:
        good=sum(bool(c['secure']) for c in controls); points=round(100*good/len(controls))
        cats.append(('System configuration',20,points,f'{good} of {len(controls)} verified controls meet their check'))
    if processes is not None:
        flagged=sum(bool(p.get('reasons')) for p in processes)
        cats.append(('Process indicators',15,max(0,100-min(100,flagged*20)),f'{flagged} process(es) matched review rules'))
    # A process snapshot alone cannot support a posture score; require at least
    # one Windows security configuration check (firewall or Defender).
    if not any(c[0] in ('Firewall','Antivirus','System configuration') for c in cats):return None,cats
    if not cats:return None,[]
    weight=sum(c[1] for c in cats); score=round(sum(c[1]*c[2] for c in cats)/weight)
    return score,[{'category':n,'weight':w,'score':s,'detail':d} for n,w,s,d in cats]

def label(score):
    if score is None:return 'Insufficient data'
    return 'Good' if score>=80 else ('Attention required' if score>=50 else 'Critical findings')
