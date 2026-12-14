"""End-to-end MCP HTTP test (legacy handshake, JSON or SSE responses)."""
import argparse, json, sys
from urllib.request import Request, urlopen
from urllib.error import HTTPError

class Client:
    def __init__(self, url):
        self.url=url; self.seq=0; self.version=None; self.session=None
    def call(self, method, params=None, notify=False):
        self.seq+=1
        payload={'jsonrpc':'2.0','method':method}
        if not notify: payload['id']=self.seq
        if params is not None: payload['params']=params
        headers={'Content-Type':'application/json','Accept':'application/json, text/event-stream'}
        if self.version: headers['MCP-Protocol-Version']=self.version
        if self.session: headers['Mcp-Session-Id']=self.session
        with urlopen(Request(self.url,json.dumps(payload).encode(),headers),timeout=15) as res:
            self.session=res.headers.get('Mcp-Session-Id') or self.session
            if notify:
                assert res.status==202, f'Expected 202, got {res.status}'
                return None
            if res.headers.get_content_type()=='text/event-stream':
                data=None
                for line in res:
                    if line.startswith(b'data:'):
                        obj=json.loads(line[5:].strip())
                        if obj.get('id')==self.seq: data=obj; break
                if data is None: raise RuntimeError('SSE response missing RPC result')
            else: data=json.load(res)
        assert data.get('id')==self.seq, data
        return data

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('url',nargs='?',default='http://127.0.0.1:18788/mcp'); args=parser.parse_args()
    c=Client(args.url)
    init=c.call('initialize',{'protocolVersion':'2025-11-25','capabilities':{},'clientInfo':{'name':'cg-mcp-test','version':'0.1.0'}})['result']
    c.version=init['protocolVersion']; print('PASS initialize:',c.version,init['serverInfo'])
    c.call('notifications/initialized',notify=True); print('PASS initialized notification')
    assert 'result' in c.call('ping'); print('PASS ping')
    tools=c.call('tools/list')['result']['tools']; names={t['name'] for t in tools}
    assert names=={'server_status','echo_message','add_numbers'},names
    assert all(t['annotations']['readOnlyHint'] for t in tools); print('PASS tools/list:',sorted(names))
    for name,arguments,expected in [('server_status',{},'cg-mcp-test'),('echo_message',{'message':'Привет, MCP!'},'Привет, MCP!'),('add_numbers',{'a':17,'b':25},'42')]:
        result=c.call('tools/call',{'name':name,'arguments':arguments})['result']
        assert not result.get('isError'),result
        assert expected in json.dumps(result,ensure_ascii=False),result
        print('PASS',name)
    bad=c.call('tools/call',{'name':'echo_message','arguments':{'message':'x'*513}})
    assert 'error' in bad or bad.get('result',{}).get('isError'),bad; print('PASS invalid argument rejected')
    print('ALL MCP HTTP CHECKS PASSED')

if __name__=='__main__':
    try: main()
    except (Exception, AssertionError) as exc:
        print('FAIL:',repr(exc),file=sys.stderr); sys.exit(1)
