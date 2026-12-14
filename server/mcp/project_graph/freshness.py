import time
def remote_status(c,binding,max_age=900):
 if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sync_grants'").fetchone():return None
 q=c.execute('SELECT * FROM sync_grants WHERE binding=?',(binding,)).fetchone()
 if not q:return None
 f=c.execute('SELECT * FROM sync_freshness WHERE binding=?',(binding,)).fetchone()
 if not q['enabled']:return {'state':'REVOKED','stale':True}
 if not f or f['epoch']!=q['epoch'] or f['seq']!=q['last_seq']:return {'state':'UNCHECKED','stale':True}
 stale=time.time()-f['at']>max_age
 return {'state':'STALE' if stale else 'CHECKED','stale':stale,'last_check':f['at'],'source_seq':f['seq']}
