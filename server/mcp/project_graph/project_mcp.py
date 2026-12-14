"""Operator-only MCP tools. Register only on the authenticated CG server.
Database location is local configuration, never a remote argument.
"""
from typing import Annotated,Literal
from pydantic import Field
from mcp.types import ToolAnnotations
from registry import Graph
from project_memory import Memory,CATEGORIES
from catalog import Catalog
from group_catalog import Groups
from chat_links import Chats
ID=Annotated[str,Field(pattern=r'^[a-f0-9]{32}$')]
Query=Annotated[str,Field(max_length=200)]
Limit=Annotated[int,Field(ge=1,le=100,strict=True)]
Offset=Annotated[int,Field(ge=0,le=1000000,strict=True)]
Revision=Annotated[int,Field(ge=0,le=2**53-1,strict=True)]
READ=ToolAnnotations(readOnlyHint=True,destructiveHint=False,idempotentHint=True,openWorldHint=False)
WRITE=ToolAnnotations(readOnlyHint=False,destructiveHint=False,idempotentHint=False,openWorldHint=False)
CHANGE=ToolAnnotations(readOnlyHint=False,destructiveHint=True,idempotentHint=False,openWorldHint=False)
def register_project_tools(server,database,policy_path=None):
 base=Graph(database)
 scoped=None
 if policy_path is not None:
  from scoped_access import ScopedRegistration
  scoped=ScopedRegistration(server,base,policy_path)
  server=scoped;g=scoped.graph
 else:g=base
 m=Memory(g);c=Catalog(g);groups=Groups(g);chats=Chats(g)
 if scoped:scoped.graph.initializing=False
 @server.tool(annotations=READ)
 def project_list(query:Query='',offset:Offset=0,limit:Limit=30)->dict:
  """Search registered logical projects and components."""
  return c.projects(query,offset,limit)
 @server.tool(annotations=READ)
 def project_get(node:ID)->dict:
  """Read a logical group and its original workspace identities."""
  return groups.project(node)
 @server.tool(annotations=READ)
 def project_workspace(binding:ID)->dict:
  """Read source map version, freshness and counts."""
  return c.workspace(binding)
 @server.tool(annotations=READ)
 def project_facts(binding:ID,kind:Annotated[str,Field(min_length=1,max_length=100)],query:Query='',offset:Offset=0,limit:Limit=30)->dict:
  """Read indexed facts with source evidence, not raw files."""
  return c.facts(binding,kind,query,offset,limit)
 @server.tool(annotations=READ)
 def project_symbols(binding:ID,query:Annotated[str,Field(min_length=1,max_length=200)],offset:Offset=0,limit:Limit=30)->dict:
  """Find Graphify symbols and source locations in a workspace."""
  return c.symbols(binding,query,offset,limit)
 @server.tool(annotations=READ)
 def project_impact(node:ID,include_candidates:bool=True,offset:Offset=0,limit:Limit=30)->dict:
  """Find reviewed and possible affected projects; preserve evidence provenance."""
  return groups.dependencies(node,include_candidates,offset,limit)
 @server.tool(annotations=READ)
 def project_notes(node:ID,category:str|None=None,offset:Offset=0,limit:Limit=30)->dict:
  """Read explicitly stored project context, not operational agent memory."""
  return m.notes(node,category,offset,limit)
 @server.tool(annotations=WRITE)
 def project_note_save(node:ID,category:Literal['decision','task','milestone','documentation','verified_fact','blocked','next_step','chat_reference'],title:Annotated[str,Field(min_length=1,max_length=200)],body:Annotated[str,Field(min_length=1,max_length=16000)],note_id:ID|None=None,expected_rev:Revision=0)->dict:
  """Save or revise a project note; existing notes require exact revision."""
  return m.note(node,category,title,body,note_id,expected_rev)
 @server.tool(annotations=WRITE)
 def project_create(kind:Literal['project','component','service','queue','api','database','library','model'],name:Annotated[str,Field(min_length=1,max_length=200)],parent:ID|None=None)->dict:
  """Create a logical project or component, without creating physical directories."""
  return {'node':g.create(kind,name,parent)}
 @server.tool(annotations=CHANGE)
 def project_move(node:ID,parent:ID|None,expected_rev:Revision)->dict:
  """Move a logical node in the hierarchy; never move physical source files."""
  return g.reparent(node,parent,expected_rev)
 @server.tool(annotations=READ)
 def project_merge_preview(source:ID,target:ID)->dict:
  """Preview logical grouping and return a hash bound to the current registry revision."""
  return m.preview(source,target)
 @server.tool(annotations=CHANGE)
 def project_merge_apply(source:ID,target:ID,preview_hash:Annotated[str,Field(pattern=r'^[a-f0-9]{64}$')])->dict:
  """Apply an explicitly reviewed preview. All original workspaces and evidence remain intact."""
  return m.merge(source,target,preview_hash)
 @server.tool(annotations=CHANGE)
 def project_merge_undo(change_id:ID)->dict:
  """Undo a logical grouping without deleting source data."""
  return m.undo(change_id)

 @server.tool(annotations=READ)
 def project_chats(node:ID,offset:Offset=0,limit:Limit=30)->dict:
  """List explicitly linked chat references and project-specific notes. No transcript retrieval."""
  return chats.list(node,offset,limit)
 @server.tool(annotations=WRITE)
 def project_chat_link(node:ID,url:Annotated[str,Field(min_length=1,max_length=1024)],title:Annotated[str,Field(min_length=1,max_length=200)],context:Annotated[str,Field(max_length=16000)]='',expected_rev:Revision=0)->dict:
  """Link an explicit ChatGPT URL to a project; does not access the conversation."""
  return chats.link(node,url,title,context,expected_rev)
 @server.tool(annotations=CHANGE)
 def project_chat_unlink(node:ID,chat:ID,expected_rev:Revision)->dict:
  """Remove only the project reference, never delete the conversation."""
  return chats.unlink(node,chat,expected_rev)
