"""Durable encrypted snapshot outbox and authenticated receipts.
Local trusted transport adapters deliver opaque packets; no credentials in queue.
"""
import hashlib,hmac,json,sqlite3,time
from contextlib import contextmanager
from registry import encode,Conflict
from sync import digest
from sync_envelope import seal,open_envelope,header
DOMAIN=b'CG-SNAPSHOT-RECEIPT-V1\x00'
def receipt_mac(key,body):
 return hmac.new(key,DOMAIN+encode(body).encode(),hashlib.sha256).hexdigest()
def packet_hash(packet):return hashlib.sha256(encode(packet).encode()).hexdigest()
def deliver(intake,packet,lookup):
 h=header(packet.get('binding'),packet.get('epoch'),packet.get('seq'))
 device,key=lookup(h['binding'],h['epoch'])
 h,p=open_envelope(key,packet)
 result=intake.accept(device,h['binding'],h['epoch'],h['seq'],p,digest(p))
 body={**h,'packet_sha256':packet_hash(packet),'central_revision':result['revision']}
 return {**body,'mac':receipt_mac(key,body)}
class Outbox:
 def __init__(self,path):
  self.path=str(path)
  with self.tx() as c:
   c.execute('CREATE TABLE IF NOT EXISTS queue(binding TEXT,epoch TEXT,seq INTEGER,sha256 TEXT,packet TEXT,receipt TEXT,PRIMARY KEY(binding,epoch,seq))')
 @contextmanager
 def tx(self):
  c=sqlite3.connect(self.path,timeout=10)
  try:
   c.execute('BEGIN IMMEDIATE');yield c;c.commit()
  except BaseException:c.rollback();raise
  finally:c.close()
 def enqueue(self,key,binding,epoch,seq,payload):
  h=header(binding,epoch,seq);d=digest(payload)
  with self.tx() as c:
   old=c.execute('SELECT sha256,packet FROM queue WHERE binding=? AND epoch=? AND seq=?',(binding,epoch,seq)).fetchone()
   if old:
    if old[0]!=d:raise Conflict('outbox sequence conflict')
    return json.loads(old[1])
   latest=c.execute('SELECT MAX(seq) FROM queue WHERE binding=? AND epoch=? AND receipt IS NOT NULL',(binding,epoch)).fetchone()[0]
   if latest is not None and seq<=latest:raise Conflict('older than acknowledged snapshot')
   if c.execute('SELECT COUNT(*) FROM queue').fetchone()[0]>=256:raise ValueError('outbox total count limit')
   if c.execute('SELECT COUNT(*) FROM queue WHERE receipt IS NULL').fetchone()[0]>=64:raise ValueError('outbox count limit')
   p=seal(key,binding,epoch,seq,payload);raw=encode(p)
   used=c.execute('SELECT COALESCE(SUM(LENGTH(packet)),0) FROM queue').fetchone()[0]
   if used+len(raw)>128*1024*1024:raise ValueError('outbox byte limit')
   c.execute('INSERT INTO queue VALUES(?,?,?,?,?,NULL)',(binding,epoch,seq,d,raw))
   return p
 def pending(self,binding,epoch):
  with self.tx() as c:
   r=c.execute('SELECT packet FROM queue WHERE binding=? AND epoch=? AND receipt IS NULL ORDER BY seq LIMIT 1',(binding,epoch)).fetchone()
  return json.loads(r[0]) if r else None
 def acknowledge(self,key,packet,receipt):
  h=header(packet['binding'],packet['epoch'],packet['seq'])
  if not isinstance(receipt,dict) or set(receipt)!=set(h)|{'packet_sha256','central_revision','mac'}:raise ValueError('invalid receipt')
  body={k:v for k,v in receipt.items() if k!='mac'}
  if any(body[k]!=v for k,v in h.items()) or body['packet_sha256']!=packet_hash(packet) or type(body['central_revision']) is not int or body['central_revision']<1:raise ValueError('receipt mismatch')
  if not isinstance(receipt['mac'],str) or not hmac.compare_digest(receipt['mac'],receipt_mac(key,body)):raise PermissionError('receipt authentication failed')
  with self.tx() as c:
   r=c.execute('SELECT packet,receipt FROM queue WHERE binding=? AND epoch=? AND seq=?',(h['binding'],h['epoch'],h['seq'])).fetchone()
   if not r or r[0]!=encode(packet):raise Conflict('packet not queued')
   if r[1] and r[1]!=encode(receipt):raise Conflict('receipt conflict')
   c.execute('UPDATE queue SET receipt=? WHERE binding=? AND epoch=? AND seq=?',(encode(receipt),h['binding'],h['epoch'],h['seq']))
   # Retain latest confirmed packet as high-water mark; older acknowledged packets
   # are no longer needed locally. Central receipt history is preserved.
   c.execute('DELETE FROM queue WHERE binding=? AND epoch=? AND seq<? AND receipt IS NOT NULL',(h['binding'],h['epoch'],h['seq']))

  return body['central_revision']
 def flush_one(self,key,binding,epoch,transport):
  p=self.pending(binding,epoch)
  if p is None:return {'state':'EMPTY'}
  r=transport(p)
  return {'state':'DELIVERED','revision':self.acknowledge(key,p,r)}
