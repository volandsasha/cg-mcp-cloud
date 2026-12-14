"""Authenticated freshness reports. A replay never extends freshness.
Clock skew allowance is bounded; sequence counters survive collector restart.
"""
import hashlib,hmac,time
from registry import encode,Conflict
from sync_envelope import header
from sync import HASH
DOMAIN=b'CG-SNAPSHOT-HEARTBEAT-V1\x00'
ACK=b'CG-SNAPSHOT-HEARTBEAT-ACK-V1\x00'
def mac(key,domain,body):
 if not isinstance(key,bytes) or len(key)!=32:raise ValueError('bad key')
 return hmac.new(key,domain+encode(body).encode(),hashlib.sha256).hexdigest()
def sign(key,binding,epoch,seq,digest,counter,now=None):
 h=header(binding,epoch,seq)
 if not isinstance(digest,str) or not HASH.fullmatch(digest) or type(counter) is not int or not 1<=counter<=2**53-1:raise ValueError('bad heartbeat')
 body={**h,'sha256':digest,'counter':counter,'issued':int(time.time() if now is None else now)}
 return {**body,'mac':mac(key,DOMAIN,body)}
def accept(intake,packet,lookup,now=None):
 now=time.time() if now is None else now
 if not isinstance(packet,dict) or set(packet)!={'binding','epoch','seq','version','sha256','counter','issued','mac'}:raise ValueError('bad heartbeat')
 h=header(packet['binding'],packet['epoch'],packet['seq'])
 if packet['version']!=1 or type(packet['version']) is not int or type(packet['counter']) is not int or not 1<=packet['counter']<=2**53-1 or type(packet['issued']) is not int or not isinstance(packet['sha256'],str) or not HASH.fullmatch(packet['sha256']):raise ValueError('bad heartbeat')
 device,key=lookup(h['binding'],h['epoch']);body={k:v for k,v in packet.items() if k!='mac'}
 if not isinstance(packet['mac'],str) or not hmac.compare_digest(packet['mac'],mac(key,DOMAIN,body)):raise PermissionError('heartbeat authentication')
 if abs(now-packet['issued'])>60:raise ValueError('heartbeat time window')
 with intake.g.tx() as c:
  c.execute('CREATE TABLE IF NOT EXISTS heartbeat_counters(binding TEXT PRIMARY KEY,epoch TEXT NOT NULL,counter INTEGER NOT NULL,packet_hash TEXT NOT NULL)')
  q=c.execute('SELECT * FROM sync_grants WHERE binding=?',(h['binding'],)).fetchone()
  if not q or not q['enabled'] or q['device']!=device or q['epoch']!=h['epoch']:raise PermissionError('heartbeat not authorized')
  if q['last_seq']!=h['seq']:raise Conflict('heartbeat old snapshot')
  r=c.execute('SELECT sha256,central_rev FROM sync_receipts WHERE binding=? AND epoch=? AND seq=?',(h['binding'],h['epoch'],h['seq'])).fetchone()
  if not r or r['sha256']!=packet['sha256']:raise Conflict('heartbeat digest mismatch')
  latest=c.execute('SELECT rev,complete FROM snapshots WHERE binding=? ORDER BY rev DESC LIMIT 1',(h['binding'],)).fetchone()
  if not latest or latest['rev']!=r['central_rev'] or not latest['complete']:raise Conflict('heartbeat cannot confirm incomplete or superseded snapshot')
  ph=hashlib.sha256(encode(packet).encode()).hexdigest()
  old=c.execute('SELECT * FROM heartbeat_counters WHERE binding=?',(h['binding'],)).fetchone()
  if old and old['epoch']==h['epoch'] and packet['counter']<=old['counter']:
   if packet['counter']!=old['counter'] or ph!=old['packet_hash']:raise Conflict('heartbeat replay')
   state='EXISTING'
  else:
   c.execute('INSERT INTO heartbeat_counters VALUES(?,?,?,?) ON CONFLICT(binding) DO UPDATE SET epoch=excluded.epoch,counter=excluded.counter,packet_hash=excluded.packet_hash',(h['binding'],h['epoch'],packet['counter'],ph))
   c.execute('INSERT INTO sync_freshness VALUES(?,?,?,?) ON CONFLICT(binding) DO UPDATE SET epoch=excluded.epoch,at=excluded.at,seq=excluded.seq',(h['binding'],h['epoch'],now,h['seq']))
   state='CHECKED'
 ack={**h,'counter':packet['counter'],'packet_hash':ph,'state':state}
 return {**ack,'mac':mac(key,ACK,ack)}
def check_ack(key,packet,ack):
 h=header(packet['binding'],packet['epoch'],packet['seq'])
 if not isinstance(ack,dict) or set(ack)!=set(h)|{'counter','packet_hash','state','mac'}:raise ValueError('invalid heartbeat receipt')
 b={k:v for k,v in ack.items() if k!='mac'}
 if any(b[k]!=v for k,v in h.items()) or b['counter']!=packet['counter'] or b['packet_hash']!=hashlib.sha256(encode(packet).encode()).hexdigest() or b['state'] not in ('CHECKED','EXISTING'):raise ValueError('heartbeat receipt mismatch')
 if not isinstance(ack['mac'],str) or not hmac.compare_digest(ack['mac'],mac(key,ACK,b)):raise PermissionError('heartbeat receipt authentication')
 return b['state']
def next_counter(outbox,binding,epoch):
 with outbox.tx() as c:
  c.execute('CREATE TABLE IF NOT EXISTS beat_counter(binding TEXT,epoch TEXT,counter INTEGER NOT NULL,PRIMARY KEY(binding,epoch))')
  c.execute('INSERT INTO beat_counter VALUES(?,?,1) ON CONFLICT(binding,epoch) DO UPDATE SET counter=counter+1',(binding,epoch))
  return c.execute('SELECT counter FROM beat_counter WHERE binding=? AND epoch=?',(binding,epoch)).fetchone()[0]
