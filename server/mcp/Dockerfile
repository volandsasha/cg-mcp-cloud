FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
COPY server/mcp/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY server/mcp/server.py server/mcp/tools_core.py server/mcp/test_core.py server/mcp/test_mcp.py ./
RUN python -m unittest -v test_core && python -c 'from server import mcp'
COPY server/mcp/control_bridge.py ./
COPY server/mcp/agent_gateway.py server/mcp/portable_mcp.py ./
COPY server/mcp/job_bridge.py ./
COPY server/mcp/connection_mcp.py ./
COPY server/mcp/dc_proxy.py server/mcp/dc-tools.json ./
COPY server/mcp/graph_job.py ./
COPY server/mcp/memory_core.py server/mcp/memory_index.py server/mcp/memory_http.py server/mcp/local_llm.py ./
COPY project_graph/ /app/project_graph/
ENV PYTHONPATH=/app/project_graph
RUN mkdir /project-data && chown 10001:10001 /project-data
USER 10001:10001
EXPOSE 18788
CMD ["python", "control_bridge.py"]
