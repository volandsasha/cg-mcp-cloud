"""Single-file HTTPS range transfer. Explicit peer, CA, ticket and expected file hash."""
import hashlib,hmac,http.client,http.server,re,ssl,time,os
from pathlib import Path
from urllib.parse import urlsplit
from receiver import CHUNK,MAX_SIZE
def server(path,bind,peer,ticket,cert,key,ttl=90):
 p=Path(path)
 if not p.is_file() or p.is_symlink() or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}',ticket) or not 1<=ttl<=300:raise ValueError('invalid configured sender')
 with p.open('rb') as f:
  size=os.fstat(f.fileno()).st_size
  if size>MAX_SIZE:raise ValueError('file too large')
  digest=hashlib.file_digest(f,'sha256').hexdigest()
  initial=os.fstat(f.fileno())
  class H(http.server.BaseHTTPRequestHandler):
   def setup(self):
    super().setup();self.connection.settimeout(10)
   def log_message(self,*a):pass
   def do_GET(self):
    auth=self.headers.get_all('Authorization',[])
    if self.client_address[0]!=peer or self.path!='/file' or len(auth)!=1 or not hmac.compare_digest(auth[0],'Bearer '+ticket):self.send_error(404);return
    m=re.fullmatch(r'bytes=([0-9]{1,12})-([0-9]{1,12})',self.headers.get('Range',''))
    if not m:self.send_error(416);return
    a,b=map(int,m.groups())
    if b<a or b>=size or b-a+1>CHUNK:self.send_error(416);return
    current=os.fstat(f.fileno())
    if (current.st_size,current.st_mtime_ns)!=(initial.st_size,initial.st_mtime_ns):self.send_error(409);return
    f.seek(a);data=f.read(b-a+1)
    current=os.fstat(f.fileno())
    if len(data)!=b-a+1 or (current.st_size,current.st_mtime_ns)!=(initial.st_size,initial.st_mtime_ns):self.send_error(409);return
    self.send_response(206);self.send_header('Content-Length',str(len(data)));self.send_header('Content-Range',f'bytes {a}-{b}/{size}');self.send_header('X-Chunk-SHA256',hashlib.sha256(data).hexdigest());self.end_headers();self.wfile.write(data)
  s=http.server.HTTPServer((bind,0),H);s.timeout=1
  ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_2;ctx.load_cert_chain(cert,key)
  # Handshake occurs in handler with a bounded timeout, not in unbounded accept.
  original=s.get_request
  def accept():
   raw,addr=original();raw.settimeout(10)
   try:return ctx.wrap_socket(raw,server_side=True),addr
   except BaseException:raw.close();raise
  s.get_request=accept
  print('READY',s.server_port,size,digest,flush=True)
  end=time.monotonic()+ttl
  try:
   while time.monotonic()<end:s.handle_request()
  finally:s.server_close()
def pull(receiver,i,url,ca,ticket,name,size,digest,max_chunks=None):
 u=urlsplit(url)
 if u.scheme!='https' or not u.hostname or u.username or u.password or u.path!='/file' or u.query or u.fragment or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}',ticket):raise ValueError('invalid configured transport')
 ctx=ssl.create_default_context(cafile=str(ca));ctx.minimum_version=ssl.TLSVersion.TLSv1_2
 state=receiver.begin(i,name,size,digest)
 if state['state']=='DONE':return state
 offset=state['offset'];n=0
 while offset<size:
  if max_chunks is not None and n>=max_chunks:return {'state':'PAUSED','offset':offset}
  end=min(offset+CHUNK,size)-1
  c=http.client.HTTPSConnection(u.hostname,u.port or 443,context=ctx,timeout=10)
  try:
   c.request('GET','/file',headers={'Authorization':'Bearer '+ticket,'Range':f'bytes={offset}-{end}'})
   r=c.getresponse()
   if r.status!=206 or r.getheader('Content-Range')!=f'bytes {offset}-{end}/{size}':raise ValueError('range rejected')
   data=r.read(CHUNK+1)
   if len(data)!=end-offset+1:raise ValueError('length mismatch')
   result=receiver.append(i,offset,data,r.getheader('X-Chunk-SHA256'))
  finally:c.close()
  offset=result['offset'];n+=1
 return receiver.finish(i)
