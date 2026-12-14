// Opt-in CG Worker adapter. Reuse the original Desktop Commander policy and shell resolver.
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {spawnSync} from 'node:child_process';
const emit=(r)=>{fs.writeSync(1,JSON.stringify(r)+'\n');process.exit(0)};
const fail=(state,summary)=>{fs.writeSync(1,JSON.stringify({isError:true,content:[{type:'text',text:summary}],structuredContent:{state,summary}})+'\n');process.exit(0)};
const [dcRoot,workerRoot,python,jobId,op]=process.argv.slice(2);
try {
 if (![dcRoot,workerRoot,python].every(p=>p&&path.isAbsolute(p))||!/^[a-f0-9]{32}$/.test(jobId)||!['run','result','graph_lookup','graph_analyze','graph_result'].includes(op)) fail('FAILED','Invalid local Worker configuration');
 const raw=fs.readFileSync(0);
 if(raw.length>65536) fail('FAILED','Worker request too large');
 const args=JSON.parse(raw.toString('utf8'));
 // Keep vendor diagnostics out of the structured stdout channel.
 console.log=console.warn=console.error=()=>{};
 if(op.startsWith('graph_')){
  const r=spawnSync(python,['-m','aiworker.graph_cli',op,jobId],{cwd:process.cwd(),input:raw,env:{...process.env,PYTHONPATH:workerRoot,PYTHONSAFEPATH:'1'},encoding:'utf8',windowsHide:true,timeout:35000,maxBuffer:1024*1024});
  if(r.error||r.signal||r.status!==0)fail('UNKNOWN','Graph Worker reply interrupted');
  let v;try{v=JSON.parse(r.stdout)}catch{fail('UNKNOWN','Invalid graph Worker reply')}
  if(!v||typeof v.state!=='string')fail('UNKNOWN','Invalid graph state');
  if(op==='graph_analyze'){
   if(!/^[a-f0-9]{32}$/.test(v.job_id||''))fail(v.state,'Graph admission not confirmed');
   emit({isError:false,content:[{type:'text',text:'Graph analysis admitted; use original CG job ID with worker.graph_result.'}],structuredContent:{state:v.state,worker_job_id:v.job_id,cg_job_id:jobId,admission_only:true,kind:'graph_analyze'}});
  }
  if(op==='graph_result'&&(v.job_id!==args.worker_job_id||v.result_withheld))fail('POLICY_BLOCKED','Graph result unavailable or withheld');
  if(op==='graph_lookup'&&v.state!=='READY')fail(v.state,'Graph lookup unavailable');
  if(Buffer.byteLength(JSON.stringify(v),'utf8')>24000)fail('NEEDS_INFO','Graph result exceeds transport budget; request narrower analysis');
  emit({isError:false,content:[{type:'text',text:'Graph response; see structuredContent.'}],structuredContent:v});
 }
 let cli;
 let env=process.env;
 if(op==='run'){
  const dist=path.join(dcRoot,'node_modules','@wonderwhy-er','desktop-commander','dist');
  const imp=f=>import(pathToFileURL(path.join(dist,f)).href);
  const {StartProcessArgsSchema}=await imp('tools/schemas.js');
  const {configManager}=await imp('config-manager.js');
  const {commandManager}=await imp('command-manager.js');
  const sh=await imp('utils/shell.js');
  const {find,...original}=args;
  if(typeof find!=='string'||!find.trim()||find.length>1000)fail('FAILED','Invalid find goal');
  const parsed=StartProcessArgsSchema.safeParse(original);
  if(!parsed.success||parsed.data.verbose_timing||/^\s*(node:local|ssh(?:\s|$))/.test(parsed.data.command))fail('FAILED','Unsupported noninteractive Worker request');
  const config=await configManager.getConfig();
  const shell=sh.getCommandShell(parsed.data.shell,config.defaultShell);
  const check=await commandManager.checkCommand(parsed.data.command,shell);
  if(commandManager.isRefused(check)||check.verdict==='unseen')fail('POLICY_BLOCKED','Original Desktop Commander command check did not approve execution; command not started');
  const spawn=sh.getShellSpawnArgs(shell,parsed.data.command);
  if(spawn.useShellOption||spawn.windowsVerbatim||!path.isAbsolute(spawn.executable)||!['powershell','posix'].includes(sh.getShellType(shell)))fail('FAILED','Shell not supported for Worker mode; use original DC');
  env=sh.getShellEnvironment();
  cli=['run','--require-worker','--id','cg-dc-'+jobId,'--find='+find,'--',spawn.executable,...spawn.args];
 }else{
  if(Object.keys(args).length!==1||typeof args.worker_job_id!=='string'||!/^[a-f0-9]{32}$/.test(args.worker_job_id))fail('FAILED','Invalid local Worker job id');
  cli=['result',args.worker_job_id];
 }
 const r=spawnSync(python,['-m','aiworker.cg_cli',...cli],{cwd:process.cwd(),env:{...env,PYTHONPATH:workerRoot,PYTHONSAFEPATH:'1'},encoding:'utf8',windowsHide:true,timeout:35000,maxBuffer:1024*1024});
 if(r.error||r.signal)fail('UNKNOWN','Worker invocation interrupted; do not repeat execution');
 let result;
 if(op==='result'&&r.status===0&&r.stdout.trim()==='OK')result={job_id:args.worker_job_id,state:'SUCCEEDED',summary:'OK'};
 else try{result=JSON.parse(r.stdout)}catch{fail('UNKNOWN','Worker response invalid; do not repeat execution')}
 if(!result||typeof result.state!=='string')fail('UNKNOWN','Worker state unknown');
 if(op==='run'){
   if(r.status!==0||!['QUEUED','EXISTING','RUNNING','PREPARING','WAITING_PROCESS','WAITING_RESOURCE','SUCCEEDED','FAILED','PARTIAL','NEEDS_INFO','POLICY_BLOCKED','CANCELLED'].includes(result.state)||!/^[a-f0-9]{32}$/.test(result.job_id||''))fail(result.state==='FAILED'?'FAILED':'UNKNOWN','Worker admission not confirmed; inspect original job');
   emit({isError:false,content:[{type:'text',text:'Worker admitted; use original CG job id '+jobId+' with worker.result. Command completion is separate.'}],structuredContent:{state:result.state,worker_job_id:result.job_id,cg_job_id:jobId,admission_only:true}});
 }else{
   if(r.status!==0||result.job_id!==args.worker_job_id)fail('UNKNOWN','Worker result unavailable or mismatched');
   emit({isError:false,content:[{type:'text',text:JSON.stringify(result)}],structuredContent:result});
 }
}catch(e){fail('UNKNOWN','Worker adapter failed; inspect local journal; do not repeat execution')}
