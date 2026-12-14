"""Strict client-only HTTPS ingress. No operator routes or arbitrary proxy targets."""
import asyncio
import http.client
import re
from starlette.responses import JSONResponse, Response

UPSTREAM = 'cg-control'
PORT = 18789
MAX_BODY = 128 * 1024
MAX_RESPONSE = 512 * 1024
PATH = re.compile(r'/agent(/v1/(?:pair|portable/(?:announce|heartbeat|close)|agent/poll|agent/jobs/[a-f0-9]{32}/(?:start|output|finish)))\Z', re.ASCII)
TOKEN = re.compile(rb'Bearer [A-Za-z0-9_-]{40,128}\Z')
SLOTS = asyncio.Semaphore(16)

async def error(scope, receive, send, code, detail):
    await JSONResponse({'detail': detail}, status_code=code, headers={'Cache-Control':'no-store'})(scope,receive,send)

def forward(path, authorization, body):
    conn = http.client.HTTPConnection(UPSTREAM, PORT, timeout=5)
    try:
        headers = {'Content-Type':'application/json', 'Accept':'application/json'}
        if authorization:
            headers['Authorization'] = authorization.decode('ascii')
        conn.request('POST', path, body=body, headers=headers)
        r = conn.getresponse()
        data = r.read(MAX_RESPONSE + 1)
        if len(data)>MAX_RESPONSE or 300<=r.status<400:
            raise ValueError('invalid upstream response')
        return r.status, data
    finally:
        conn.close()

async def agent_gateway(scope, receive, send):
    path = scope['path']
    match = PATH.fullmatch(path)
    if not match or scope.get('raw_path',path.encode()) != path.encode() or scope.get('query_string'):
        return await error(scope,receive,send,404,'not found')
    if scope['method'] != 'POST':
        return await error(scope,receive,send,405,'method not allowed')
    headers=scope['headers']
    hosts=[v for k,v in headers if k==b'host']
    if hosts not in ([b'mcp.example.invalid'],[b'mcp.example.invalid:443']):
        return await error(scope,receive,send,421,'invalid host')
    auth=[v for k,v in headers if k==b'authorization']
    if match[1]=='/v1/pair':
        if auth: return await error(scope,receive,send,400,'unexpected authorization')
    elif len(auth)!=1 or not TOKEN.fullmatch(auth[0]):
        return await error(scope,receive,send,401,'unauthorized')
    if SLOTS.locked(): return await error(scope,receive,send,503,'busy')
    async with SLOTS:
        body=bytearray()
        try:
            async with asyncio.timeout(10):
                while True:
                    msg=await receive()
                    if msg['type']=='http.disconnect': return
                    body.extend(msg.get('body',b''))
                    if len(body)>MAX_BODY: return await error(scope,receive,send,413,'body too large')
                    if not msg.get('more_body'): break
        except TimeoutError:
            return await error(scope,receive,send,408,'request timeout')
        try:
            status,data=await asyncio.to_thread(forward,match[1],auth[0] if auth else None,bytes(body))
        except (OSError,ValueError,http.client.HTTPException):
            return await error(scope,receive,send,502,'control unavailable')
        await Response(data,status_code=status,media_type='application/json',headers={'Cache-Control':'no-store'})(scope,receive,send)
