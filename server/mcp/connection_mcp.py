"""Register operator-only tools on the existing authenticated MCP server."""
from typing import Annotated, Literal
import json
from pydantic import Field
from job_bridge import JobBridge
ID=Annotated[str,Field(pattern=r'^[A-Za-z0-9_.:-]{1,128}$')]
ARG=Annotated[str,Field(min_length=1,max_length=8192)]

def register_connection_tools(secure,operator_token,read_only):
    bridge=JobBridge(operator_token)
    @secure.tool(annotations=read_only)
    def connection_list() -> dict:
        """List locally authorized connection targets and matching account metadata. Never returns passwords."""
        return bridge._call('GET','/v1/connections')
    @secure.tool(annotations=read_only)
    def connection_history(profile:ID,limit:Annotated[int,Field(ge=1,le=100)]=30)->dict:
        """Read authentication and operation history for a configured account without revealing credentials."""
        return bridge._call('GET',f'/v1/connections/history/{profile}?limit={limit}')
    @secure.tool()
    def ssh_exec(target:ID,request_id:ID,command:ARG,profile:ID|None=None,find:Annotated[str,Field(min_length=1,max_length=1000)]|None=None,wait:bool=False,worker:bool=True)->dict:
        """Execute an SSH command on a locally authorized target with its stored account. Reuse request_id on retries. If selection_required, ask the user to choose the profile and submit a new request ID. No automatic sudo. With find or wait=true, a configured local Worker runs the original command once, keeps full output locally and analyzes it after completion. Poll connection_status(refresh_worker=true). worker=false bypasses analysis and retains ordinary SSH limits. Unsupported worker target fails before execution. For RUNNING, call connection_status. UNKNOWN means do not automatically repeat."""
        return bridge._call('POST','/v1/connections/run',dict(target=target,request_id=request_id,operation='ssh_exec',argument=command,profile=profile,find=find,wait=wait,worker=worker))
    @secure.tool(annotations=read_only)
    def sftp_stat(target:ID,request_id:ID,path:ARG,profile:ID|None=None)->dict:
        """Get SFTP file metadata on a locally authorized target using a separately permitted SFTP profile. Reuse request_id on retry; use connection_status if RUNNING."""
        return bridge._call('POST','/v1/connections/run',dict(target=target,request_id=request_id,operation='sftp_stat',argument=path,profile=profile))
    @secure.tool()
    def sudo_diagnostics(target:ID,request_id:ID,action:Literal['identity','docker_ps','docker_stats'],profile:ID|None=None)->dict:
        """Run a fixed privileged diagnostic on a locally authorized target. Uses a separately authorized sudo credential. No arbitrary commands. Profile selects the sudo account if needed. Reuse request_id on retry; use connection_status for RUNNING."""
        return bridge._call('POST','/v1/connections/run',dict(target=target,request_id=request_id,operation='sudo_diagnostics',argument=action,profile=profile))
    @secure.tool()
    def sudo_exec(target:ID,request_id:ID,action:Literal['identity','docker_ps','docker_stats','docker_restart','docker_start','docker_stop','service_status','service_restart','service_start','service_stop','deploy_approved','deploy_status'],resource:Annotated[str,Field(max_length=128)]='',profile:ID|None=None)->dict:
        """Execute only an administrator-preapproved operation on an exact approved host and resource. No free-form commands, shell, scripts, extra arguments, or policy modification. Consult connection_list for allowed actions and exact resource names. Start/stop/restart/deploy require user authorization and exact local grants. deploy_approved only queues a root-owned, locally reviewed release for one of the fixed CG services; check deploy_status for the actual completion. It cannot deploy arbitrary caller-supplied paths or commands. Use an empty resource for identity/docker_ps/docker_stats. Reuse request_id on retry; use connection_status for RUNNING. Do not retry UNKNOWN automatically."""
        argument=json.dumps({'action':action,'resource':resource},separators=(',',':'))
        return bridge._call('POST','/v1/connections/run',dict(target=target,request_id=request_id,operation='sudo_exec',argument=argument,profile=profile))
    @secure.tool()
    def connection_enroll(profile:ID,request_id:ID,fingerprint:Annotated[str,Field(pattern=r'^SHA256:[A-Za-z0-9+/]{43}$')]|None=None)->dict:
        """Enroll a locally approved saved SSH profile. Without fingerprint, returns the observed host fingerprint without sending a password. Obtain the user's independently verified confirmation before providing a fingerprint with a new request_id. Reuse request_id on retries; use connection_status for RUNNING. Never auto-retry failed authentication or trust a changed key. No sudo or secret export."""
        return bridge._call('POST','/v1/connections/enroll',dict(profile=profile,request_id=request_id,fingerprint=fingerprint))
    @secure.tool(annotations=read_only)
    def connection_status(request_id:ID,refresh_worker:bool=False)->dict:
        """Read existing SSH/SFTP request status and result. refresh_worker reads the compact local Worker result for this exact request. Does not repeat execution."""
        return bridge._call('GET',f'/v1/connections/status/{request_id}'+('?refresh_worker=true' if refresh_worker else ''))
