"""Explicit refresh of registered workspace; skip unchanged inputs, preserve last good snapshot."""
import hashlib,json,os
from scan import is_link
from pathlib import Path
from registry import encode
from scan import scan,SCANNER_VERSION
from config_scan import scan_configs
from graphify_adapter import manifest,extract
from snapshots import Snapshots

def signature(items):
 return hashlib.sha256(encode(sorted((x['path'],x['sha256']) for x in items)).encode()).hexdigest()

def refresh(graph,binding,device,root,graphify=None,lease=None):
 root=Path(root); platform='windows' if os.name=='nt' else 'linux'
 with graph.tx() as c:
  b=c.execute('SELECT * FROM bindings WHERE id=?',(binding,)).fetchone()
  canonical=str(root).casefold() if platform=='windows' else str(root)
  if not b or b['device']!=device or b['platform']!=platform or b['root']!=canonical:raise ValueError('workspace mismatch')
 s=Snapshots(graph);old=s.view(binding);rev=old['latest']['rev'] if old['latest'] else 0
 try:
  previous=old['current_complete']
  if previous and any(f.get('kind')=='scanner_version' and f.get('version')==SCANNER_VERSION for f in previous['facts']):
   previous={**previous,'scanner_version':SCANNER_VERSION}
  else:previous=None
  code=scan(root,previous=previous);cfg=scan_configs(root)
  result={'manifest':code['manifest']+cfg['manifest'],'facts':code['facts']+cfg['facts']+[{'kind':'scanner_version','version':SCANNER_VERSION}],'complete':code['complete'] and cfg['complete'],'errors':code['errors']+cfg['errors']}
 except (ValueError,OSError) as e:
  result={'manifest':[],'facts':[],'complete':False,'errors':[{'reason':'workspace_'+type(e).__name__}]}
  rev=s.publish(binding,rev,result,lease=lease)
  return {'state':'INCOMPLETE','revision':rev,'facts':0,'errors':result['errors']}
 if graphify:
  try:
   exe=Path(graphify)
   if not exe.is_absolute() or not exe.is_file():raise ValueError('invalid Graphify executable')
   metadata=[]
   for lib in [exe.parent.parent/'Lib/site-packages',*exe.parent.parent.glob('lib/python*/site-packages')]:
    for d in sorted(lib.glob('graphify*.dist-info')):
     for name in ('METADATA','RECORD'):
      p=d/name
      if p.is_file() and p.stat().st_size<=8*1024*1024:metadata.append([d.name,name,hashlib.sha256(p.read_bytes()).hexdigest()])
   engine={'sha256':hashlib.sha256(exe.read_bytes()).hexdigest(),'package_metadata':metadata,'policy':2}
   hashes={p:hashlib.sha256(data).hexdigest() for p,data in manifest(root).items()}
   paths={m['path']:m for m in result['manifest']}
   for p,h in hashes.items():
    if p in paths and paths[p]['sha256']!=h:raise ValueError('source changed during scan')
    if p not in paths:result['manifest'].append({'path':p,'sha256':h})
   prev=old['current_complete']
   unchanged=bool(previous and prev and not old['stale'] and result['complete'] and signature(prev['manifest'])==signature(result['manifest']) and any(f.get('kind')=='graphify_index' and f.get('engine')==engine for f in prev['facts']))
   if unchanged:return {'state':'UNCHANGED','revision':rev,'facts':len(prev['facts']),'parsed_files':code.get('parsed_files',0),'reused_files':code.get('reused_files',0)}
   g=extract(root,graphify)
   if g['manifest']!=hashes:raise ValueError('source changed during Graphify extraction')
   result['facts'].append({'kind':'graphify_index','value':g,'engine':engine,'status':'observed_static'})
  except Exception as e:
   result['complete']=False;result['errors'].append({'reason':'graphify_'+type(e).__name__})
 elif previous and old['current_complete'] and not old['stale'] and result['complete'] and signature(old['current_complete']['manifest'])==signature(result['manifest']) and not any(f.get('kind')=='graphify_index' for f in old['current_complete']['facts']):
  return {'state':'UNCHANGED','revision':rev,'facts':len(old['current_complete']['facts']),'parsed_files':code.get('parsed_files',0),'reused_files':code.get('reused_files',0)}
 rev=s.publish(binding,rev,result,lease=lease)
 return {'state':'UPDATED' if result['complete'] else 'INCOMPLETE','revision':rev,'facts':len(result['facts']),'errors':result['errors'],'parsed_files':code.get('parsed_files',0),'reused_files':code.get('reused_files',0)}
