FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CG_DATA=/data
WORKDIR /app
COPY server/control/requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY server/control/control.py server/control/admin.py server/control/portable_registry.py ./
COPY server/control/agent3_resolver.py server/control/credential_registry.py server/control/connection_registry.py server/control/connection_executor.py server/control/connection_api.py server/control/grant_connection.py server/control/cg_enrollment.py server/control/admin_policy.py server/control/known_hosts.cg ./
COPY server/control/graph_job.py server/control/worker_route.py ./
USER 10001:10001
EXPOSE 18789
CMD ["python","admin.py","serve","--host","0.0.0.0"]
