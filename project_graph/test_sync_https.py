import datetime,ipaddress,os,ssl,tempfile,threading,unittest
from pathlib import Path
from http.server import HTTPServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from registry import Graph
from sync import Intake
from sync_delivery import Outbox
from sync_https import handler,send_https
class Tests(unittest.TestCase):
 def test_tls(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d);k=ec.generate_private_key(ec.SECP256R1());name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'local fixture')]);now=datetime.datetime.now(datetime.timezone.utc)
   cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=None),True).add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]),False).sign(k,hashes.SHA256())
   other=ec.generate_private_key(ec.SECP256R1())
   wrong=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(other.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-datetime.timedelta(minutes=1)).not_valid_after(now+datetime.timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=None),True).sign(other,hashes.SHA256())
   (p/'wrong-ca').write_bytes(wrong.public_bytes(serialization.Encoding.PEM))
   (p/'cert').write_bytes(cert.public_bytes(serialization.Encoding.PEM));(p/'key').write_bytes(k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
   g=Graph(p/'central');b=g.bind(g.create('project','demo'),'win',r'C:\lab','windows');i=Intake(g);e=i.grant(b,'win');key=os.urandom(32)
   def lookup(binding,epoch):
    if (binding,epoch)!=(b,e):raise PermissionError('scope')
    return 'win',key
   s=HTTPServer(('127.0.0.1',0),handler(i,lookup));ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(p/'cert',p/'key');s.socket=ctx.wrap_socket(s.socket,server_side=True)
   t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
   try:
    o=Outbox(p/'outbox');o.enqueue(key,b,e,1,{'manifest':[],'facts':[],'errors':[],'complete':True})
    url=f'https://127.0.0.1:{s.server_port}/snapshot'
    with self.assertRaises(ssl.SSLCertVerificationError):o.flush_one(key,b,e,lambda packet:send_https(url,p/'wrong-ca',packet))
    self.assertEqual(o.flush_one(key,b,e,lambda packet:send_https(url,p/'cert',packet))['revision'],1)
    self.assertIsNone(o.pending(b,e))
    from sync_heartbeat import sign,check_ack,next_counter
    from sync import digest
    payload={'manifest':[],'facts':[],'errors':[],'complete':True}
    beat=sign(key,b,e,1,digest(payload),next_counter(o,b,e))
    ack=send_https(url.replace('/snapshot','/heartbeat'),p/'cert',beat)
    self.assertEqual(check_ack(key,beat,ack),'CHECKED')
    self.assertEqual(check_ack(key,beat,send_https(url.replace('/snapshot','/heartbeat'),p/'cert',beat)),'EXISTING')
   finally:s.shutdown();s.server_close();t.join(5)
if __name__=='__main__':unittest.main()
