"""One bounded collector cycle, explicitly mapped local/central binding.
Scheduling and credential storage are external. No automatic enrollment."""
from refresh import refresh
from sync import export_snapshot
def cycle(graph,outbox,device,local_binding,root,central_binding,epoch,key,transport,graphify=None,heartbeat_transport=None):
 # Flush durable pending packets before scanning again.
 sent=[]
 for _ in range(8):
  result=outbox.flush_one(key,central_binding,epoch,transport)
  if result['state']=='EMPTY':break
  sent.append(result['revision'])
 else:return {'state':'BACKLOG','delivered':sent}
 scan=refresh(graph,local_binding,device,root,graphify)
 snap=export_snapshot(graph,local_binding)
 outbox.enqueue(key,central_binding,epoch,snap['seq'],snap['payload'])
 result=outbox.flush_one(key,central_binding,epoch,transport)
 if result['state']=='DELIVERED':sent.append(result['revision'])
 beat=None
 if not sent and scan['state']=='UNCHANGED' and snap['payload']['complete'] and heartbeat_transport is not None:
  from sync_heartbeat import sign,check_ack,next_counter
  p=sign(key,central_binding,epoch,snap['seq'],snap['sha256'],next_counter(outbox,central_binding,epoch))
  beat=check_ack(key,p,heartbeat_transport(p))
 return {'state':scan['state'],'local_revision':snap['seq'],'delivered':sent,'heartbeat':beat}
