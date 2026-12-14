"""Authenticated local client used by MCP and Desktop Commander CLI."""
import os, json, urllib.request, urllib.error
from . import core,local_llm
PORT=int(os.environ.get('AIW_PORT','18767'))

def call(op,admin=False,**kwargs):
    try:
        token=(core.ROOT/('admin.token' if admin else 'client.token')).read_text(encoding='ascii').strip()
        req=urllib.request.Request('http://127.0.0.1:%d/'%PORT,data=json.dumps({'op':op,**kwargs},ensure_ascii=False).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer '+token})
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),local_llm.NoRedirect())
        with opener.open(req,timeout=65 if op=='routes' and admin else 45 if op=='memory_query' and kwargs.get('answer') else 32) as r: return json.loads(r.read(4*1024*1024))
    except (OSError,ValueError,urllib.error.URLError) as e:
        return {'state':'UNAVAILABLE','summary':'AI-Worker Hub недоступен. Проверьте INSTALL.log / hub.log. '+type(e).__name__}
