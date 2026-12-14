"""Explicit TLS transport for encrypted snapshot packets. No dynamic enrollment."""
import ssl,http.client,json
from urllib.parse import urlsplit
from registry import encode
MAX_WIRE=46*1024*1024
def send_https(url,ca_file,packet):
 u=urlsplit(url)
 if u.scheme!='https' or not u.hostname or u.username or u.password or u.path not in ('/snapshot','/heartbeat') or u.query or u.fragment:raise ValueError('invalid configured HTTPS endpoint')
 raw=encode(packet).encode()
 if len(raw)>MAX_WIRE:raise ValueError('wire limit')
 ctx=ssl.create_default_context(cafile=str(ca_file));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
 c=http.client.HTTPSConnection(u.hostname,u.port or 443,context=ctx,timeout=15)
 try:
  c.request('POST',u.path,body=raw,headers={'Content-Type':'application/json','Content-Length':str(len(raw))})
  r=c.getresponse()
  if r.status!=200:raise OSError('snapshot transport rejected: '+str(r.status))
  b=r.read(8193)
  if len(b)>8192:raise ValueError('receipt size')
  return json.loads(b)
 finally:c.close()
def handler(intake,lookup):
 from http.server import BaseHTTPRequestHandler
 from sync_delivery import deliver
 from sync_heartbeat import accept as accept_heartbeat
 class Handler(BaseHTTPRequestHandler):
  def setup(self):
   super().setup();self.connection.settimeout(15)
  def log_message(self,*a):pass
  def do_POST(self):
   try:
    if self.path not in ('/snapshot','/heartbeat') or self.headers.get('Content-Type')!='application/json' or self.headers.get('Transfer-Encoding'):raise ValueError('invalid request')
    sizes=self.headers.get_all('Content-Length',[])
    if len(sizes)!=1 or not sizes[0].isdigit() or not 1<=int(sizes[0])<=(8192 if self.path=='/heartbeat' else MAX_WIRE):raise ValueError('invalid size')
    raw=self.rfile.read(int(sizes[0]))
    if len(raw)!=int(sizes[0]):raise ValueError('incomplete request')
    packet=json.loads(raw)
    receipt=deliver(intake,packet,lookup) if self.path=='/snapshot' else accept_heartbeat(intake,packet,lookup)
    b=encode(receipt).encode()
   except Exception:
    self.send_error(400,'snapshot rejected');return
   self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
 return Handler
