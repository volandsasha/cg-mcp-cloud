"""Encrypted snapshot interchange. Keys must be provisioned locally, per binding/epoch.
This module is transport-neutral; no listener, no remote key enrollment."""
import json,os,base64,re
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from registry import encode
from sync import CAP,digest,validate
ID=re.compile(r'[a-f0-9]{32}\Z')
DOMAIN=b'CG-SNAPSHOT-V1\x00'
def header(binding,epoch,seq):
 if not isinstance(binding,str) or not ID.fullmatch(binding) or not isinstance(epoch,str) or not ID.fullmatch(epoch) or type(seq) is not int or not 1<=seq<=2**53-1:raise ValueError('invalid header')
 return {'binding':binding,'epoch':epoch,'seq':seq,'version':1}
def aad(h):return DOMAIN+encode(h).encode()
def seal(key,binding,epoch,seq,payload):
 if not isinstance(key,bytes) or len(key)!=32:raise ValueError('invalid key')
 h=header(binding,epoch,seq);validate(payload)
 raw=encode(payload).encode();nonce=os.urandom(12)
 return {**h,'nonce':base64.b64encode(nonce).decode(),'ciphertext':base64.b64encode(AESGCM(key).encrypt(nonce,raw,aad(h))).decode()}
def open_envelope(key,packet):
 if not isinstance(key,bytes) or len(key)!=32:raise ValueError('invalid key')
 if not isinstance(packet,dict) or set(packet)!={'binding','epoch','seq','version','nonce','ciphertext'} or type(packet['version']) is not int or packet['version']!=1:raise ValueError('invalid envelope')
 h=header(packet['binding'],packet['epoch'],packet['seq'])
 ct=packet['ciphertext'];n=packet['nonce']
 if not isinstance(ct,str) or len(ct)>4*((CAP+18)//3) or not isinstance(n,str) or len(n)!=16:raise ValueError('invalid envelope size')
 nonce=base64.b64decode(n,validate=True);raw=AESGCM(key).decrypt(nonce,base64.b64decode(ct,validate=True),aad(h))
 if len(raw)>CAP:raise ValueError('payload too large')
 p=json.loads(raw);validate(p)
 return h,p
def receive(intake,packet,key_lookup):
 # Key lookup is a local trusted mapping, never a remote argument or supplied device identity.
 if not isinstance(packet,dict):raise ValueError('invalid envelope')
 h=header(packet.get('binding'),packet.get('epoch'),packet.get('seq'))
 device,key=key_lookup(h['binding'],h['epoch'])
 checked,p=open_envelope(key,packet)
 return intake.accept(device,checked['binding'],checked['epoch'],checked['seq'],p,digest(p))
