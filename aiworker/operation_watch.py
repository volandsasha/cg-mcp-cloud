"""Wait only for a locally approved executor-owned completion marker."""
from pathlib import Path
import time,hashlib,re
from . import core

def normalize_marker(value,req):
    p=Path(value)
    if not p.is_absolute() or not p.name.endswith('.done.json') or not p.parent.is_dir():
        raise core.InputError('Invalid executor completion marker')
    parent=p.parent.resolve(strict=True)
    # A Windows 8.3 alias can resolve to a long path without being a link.
    # Reject reparse points and use the canonical path for the durable marker.
    if any(core.is_link(x) for x in (p.parent,*p.parent.parents)) or (p.exists() and core.is_link(p)) or p.is_symlink() or core.inside(parent,core.ROOT.resolve()):
        raise core.PolicyError('Invalid completion marker location')
    if not core.approved(parent,'export',core.settings()):
        raise core.PolicyError('Completion marker root not approved')
    if not any(Path(s).parent==parent for s in req['sources']):
        raise core.PolicyError('Completion marker must accompany a source')
    return str(parent/p.name)

def check_marker(jid,req):
    if core.cancel_requested(jid): return {'cancelled':True}
    p=Path(req['completion'])
    if not core.approved(p.parent,'export',core.settings()) or p.parent.resolve()!=p.parent or p.is_symlink() or (p.exists() and core.is_link(p)):
        return {'blocked':True}
    if not p.is_file():
        core.state(jid,'WAITING_PROCESS',next_check=time.time()+2)
        return {'waiting':True}
    try:
        if p.stat().st_size>4096: raise ValueError()
        d=core.load(p)
        if not isinstance(d,dict) or d.get('done') is not True or type(d.get('exit_code')) is not int:
            raise ValueError()
    except (ValueError,OSError): return {'invalid':True}
    try:
        result=completion_metadata(d,req,p)
    except (ValueError,OSError,TypeError):
        return {'invalid':True}
    core.atomic(core.jobdir(jid)/'completion.json',result)
    return {'ready':True,**result}

CAPTURE_FIELDS={'done','exit_code','child_exit_code','capture_complete','reason','captured_bytes','log_sha256'}
REASONS={'complete','capture_failed','timeout','output_limit','launch_failed','termination_unconfirmed','cancelled'}
def completion_metadata(d,req,marker):
    # Legacy markers remain readable, but cannot prove a complete capture.
    if set(d)=={'done','exit_code'}:
        return {'exit_code':d['exit_code'],'capture_verified':False}
    if set(d)!=CAPTURE_FIELDS or type(d['capture_complete']) is not bool or d['reason'] not in REASONS:
        raise ValueError('invalid capture metadata')
    if type(d['captured_bytes']) is not int or not 0<=d['captured_bytes']<=64*1024*1024:
        raise ValueError('invalid capture size')
    if d['child_exit_code'] is not None and type(d['child_exit_code']) is not int:
        raise ValueError('invalid child exit')
    if not isinstance(d['log_sha256'],str) or not re.fullmatch('[a-f0-9]{64}',d['log_sha256']):
        raise ValueError('invalid capture digest')
    if d['capture_complete']!=(d['reason']=='complete'):
        raise ValueError('inconsistent capture state')
    if d['capture_complete'] and d['child_exit_code']!=d['exit_code']:
        raise ValueError('inconsistent child exit')
    if not d['capture_complete'] and d['exit_code']==0:
        raise ValueError('incomplete capture cannot succeed')
    src=Path(marker).parent/'command.log'
    if len(req['sources'])!=1 or Path(req['sources'][0])!=src or not src.is_file() or core.is_link(src):
        raise ValueError('capture source mismatch')
    size=src.stat().st_size
    if size<d['captured_bytes'] or size>d['captured_bytes']+(0 if d['capture_complete'] else 512):
        raise ValueError('capture size mismatch')
    # Verify immutable snapshot later rather than trusting a mutable log here.
    return {k:d[k] for k in CAPTURE_FIELDS-{'done'}} | {'capture_verified':False}

def verify_snapshot(jid,req,manifest):
    """Bind completion to the exact immutable bytes analyzed by Worker."""
    if not req.get('completion'):return
    path=core.jobdir(jid)/'completion.json'
    d=core.load(path,{})
    if 'log_sha256' not in d:return
    files=manifest.get('files',{})
    name='01_command.log'
    meta=files.get(name)
    if len(files)!=1 or not meta or meta.get('sha256')!=d['log_sha256']:
        raise core.InputError('Capture snapshot digest mismatch')
    size=meta.get('bytes')
    if type(size) is not int or not d['captured_bytes']<=size<=d['captured_bytes']+(0 if d['capture_complete'] else 512):
        raise core.InputError('Capture snapshot size mismatch')
    p=core.source_file(core.jobdir(jid)/'snapshot',name)
    with p.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=d['log_sha256']:
            raise core.InputError('Capture snapshot bytes changed')
    core.atomic(path,{**d,'capture_verified':True})
