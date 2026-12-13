import psutil, socket

def collect():
    rows=[]
    try: cons=psutil.net_connections(kind='inet')
    except (psutil.AccessDenied, OSError) as e: raise PermissionError('Network connection list unavailable with the current permissions.') from e
    for c in cons:
        try:
            proc=psutil.Process(c.pid).name() if c.pid else 'Unavailable'
        except Exception: proc='Unavailable'
        rows.append({'protocol':'TCP' if c.type==socket.SOCK_STREAM else 'UDP','local':f'{c.laddr.ip}:{c.laddr.port}' if c.laddr else '', 'remote':f'{c.raddr.ip}:{c.raddr.port}' if c.raddr else '', 'state':c.status or '—','pid':c.pid or '', 'process':proc})
    return rows
