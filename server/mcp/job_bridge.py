"""Authenticated MCP operator tools. No new client routes or direct command execution."""
import base64
import hashlib
import json
import re
import urllib.error
import urllib.request
from typing import Annotated
from pydantic import Field
from graph_job import TOOLS as GRAPH_TOOLS,validate as validate_graph

ID = re.compile(r'[a-f0-9]{32}\Z', re.ASCII)
REQUEST_ID = re.compile(r'[A-Za-z0-9_.:-]{1,128}\Z', re.ASCII)
# Stage 0.2: only the actually deployed probe is enabled at the bridge.
# Future tools must be individually enabled here AND granted on the device.
ENABLED = frozenset({'agent.probe'})

class ControlError(Exception):
    pass

class JobBridge:
    def __init__(self, token, base='http://cg-control:18789'):
        if len(token) < 40:
            raise ValueError('operator token too short')
        self.token = token
        self.base = base
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def _call(self, method, path, payload=None):
        data = None if payload is None else json.dumps(payload, ensure_ascii=False, allow_nan=False).encode('utf-8')
        if data is not None and len(data) > 65536:
            raise ValueError('request too large')
        req = urllib.request.Request(self.base + path, data=data, method=method,
            headers={'Authorization': 'Bearer '+self.token, 'Content-Type':'application/json', 'Accept':'application/json'})
        try:
            with self.opener.open(req, timeout=8) as r:
                raw = r.read(512*1024+1)
            if len(raw)>512*1024:
                raise ControlError('control response too large')
            result=json.loads(raw)
            if not isinstance(result,dict):
                raise ControlError('invalid control response')
            return result
        except urllib.error.HTTPError as e:
            # Do not return upstream request/response content or credentials.
            raise ControlError(f'control rejected request: HTTP {e.code}') from None
        except (OSError, ValueError) as e:
            raise ControlError('control connection or response failed') from None

    @staticmethod
    def _id(value):
        if not isinstance(value,str) or not ID.fullmatch(value):
            raise ValueError('invalid device/job ID')
        return value

    def submit_job(self, device_id, request_id, tool, arguments):
        self._id(device_id)
        if not isinstance(request_id,str) or not REQUEST_ID.fullmatch(request_id):
            raise ValueError('invalid request ID')
        if tool=='agent.probe':
            if not isinstance(arguments,dict) or arguments:
                raise ValueError('agent.probe takes no arguments')
        elif isinstance(tool,str) and tool.startswith('dc.'):
            from dc_proxy import validate_args
            validate_args(tool[3:],arguments)
        elif tool in GRAPH_TOOLS:
            validate_graph(tool,arguments)
        elif tool=='worker.run':
            if not isinstance(arguments,dict): raise ValueError('invalid worker arguments')
            from dc_proxy import validate_args
            fields=dict(arguments); goal=fields.pop('find',None)
            if not isinstance(goal,str) or not 1<=len(goal)<=1000 or not goal.strip(): raise ValueError('find required')
            validate_args('start_process',fields)
            if fields.get('verbose_timing') or fields['command'].strip()=='node:local': raise ValueError('unsupported Worker mode')
        elif tool=='worker.result':
            if not isinstance(arguments,dict) or set(arguments)!={'job_id'}: raise ValueError('original CG job_id required')
            self._id(arguments['job_id'])
        else:
            raise ValueError('tool not enabled')
        return self._call('POST','/v1/jobs',{'request_id':request_id,'device':device_id,'tool':tool,'args':arguments})

    def job_status(self, job_id):
        return self._call('GET','/v1/jobs/'+self._id(job_id))

    def job_output(self, job_id, offset=0):
        if type(offset) is not int or not 0<=offset<=1000000:
            raise ValueError('invalid offset')
        result=self._call('GET','/v1/jobs/'+self._id(job_id)+f'/output?offset={offset}&limit=1')
        # Preserve exact bytes and verify their integrity. Text preview is optional and bounded.
        for chunk in result.get('chunks',[]):
            raw=base64.b64decode(chunk['data_b64'],validate=True)
            if hashlib.sha256(raw).hexdigest()!=chunk['sha256']:
                raise ControlError('output checksum mismatch')
        return result

    def cancel_job(self, job_id):
        return self._call('POST','/v1/jobs/'+self._id(job_id)+'/cancel',{})

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def register_job_tools(secure, operator_token, read_only):
    bridge=JobBridge(operator_token)
    @secure.tool()
    def submit_job(device_id: Annotated[str,Field(pattern=r'^[a-f0-9]{32}$')],
                   request_id: Annotated[str,Field(min_length=1,max_length=128)],
                   tool: str = 'agent.probe', arguments: dict | None = None) -> dict:
        """Submit an authorized device job. Supports agent.probe, enabled original dc.* tools, and separately granted worker.run/worker.result. Graphify: worker.graph_lookup (source,symbol), worker.graph_analyze (source,task,graph_selection), worker.graph_result (job_id); require separate grants. For result operations use original CG job_id, not local Worker ID. Reuse the same request_id for retries."""
        return bridge.submit_job(device_id,request_id,tool,{} if arguments is None else arguments)
    @secure.tool(annotations=read_only)
    def job_status(job_id: Annotated[str,Field(pattern=r'^[a-f0-9]{32}$')]) -> dict:
        """Read current state and final result of a job."""
        return bridge.job_status(job_id)
    @secure.tool(annotations=read_only)
    def job_output(job_id: Annotated[str,Field(pattern=r'^[a-f0-9]{32}$')], offset: Annotated[int,Field(ge=0,le=1000000)] = 0) -> dict:
        """Read one output chunk (base64 and SHA-256) and next offset. Use only when needed."""
        return bridge.job_output(job_id,offset)
    @secure.tool()
    def cancel_job(job_id: Annotated[str,Field(pattern=r'^[a-f0-9]{32}$')]) -> dict:
        """Request cancellation of one job; CANCEL_REQUESTED is not a completed cancellation."""
        return bridge.cancel_job(job_id)
