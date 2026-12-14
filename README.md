# CG MCP Cloud

**Connect AI agents to your infrastructure — on your terms.**

CG MCP Cloud is a self-hosted Model Context Protocol (MCP) gateway designed to connect AI assistants and coding agents to authorized computers and servers. Its goal is to make infrastructure automation practical while keeping access policies, credentials, and operational control with the operator.

## Project goals

- Connect MCP-compatible assistants to approved infrastructure.
- Support controlled remote operations and diagnostics.
- Separate permission decisions from AI-driven execution.
- Keep credentials and deployment-specific data outside the public source tree.
- Provide a foundation for integrations, testing, and community contributions.

## Central and project memory

The open-source snapshot includes indexed central memory, an authenticated MCP memory query endpoint, project graph memory, and a stateless AI Worker client. The worker can query the configured central memory over HTTPS without keeping a local copy or silently falling back to another service.

For the worker, configure its local runtime directory with `central-memory.json` (HTTPS URL ending in `/memory/query`, and an absolute `ca_file` path for a private-IP endpoint with a trusted CA) and the separate `central-memory.token` file. The example public service hostname in the source is deliberately non-resolving; configure an approved private-IP deployment with TLS instead, including its allowed Host value in the server endpoint configuration. Do not commit these files, live memory indexes, project graphs, or credentials.

## Contributing

We welcome reproducible bug reports, integration proposals, documentation improvements, and pull requests. Please use synthetic examples and never include real credentials, addresses, device inventories, or private logs.

## Security

Deploy only on infrastructure you own or are authorized to administer. Review the access policy before enabling remote tools. Do not expose a deployment to untrusted clients without appropriate authentication and transport security.

## Русская версия

CG MCP Cloud — самостоятельно развёртываемый MCP-шлюз, связывающий ИИ-ассистентов и программных агентов с разрешёнными компьютерами и серверами. Основная идея — автоматизация инфраструктуры под контролем владельца, с управляемыми разрешениями и без передачи закрытых данных в публичный репозиторий.

Проект открыт для обсуждения архитектуры, исправлений, новых интеграций и совместного развития. В исходники включены центральная память, индекс, MCP-запросы к памяти, память графов проектов и отдельный клиент AI Worker. Содержимое памяти и закрытые настройки не публикуются.

## Initial public source release

This is a sanitized source snapshot for community review and collaboration, not a preconfigured production installation. All deployed credentials, private endpoint settings, and device inventories are intentionally absent. Local worker routes are disabled by default; configure them explicitly for your own environment.

Build the two server images from the repository root:

```sh
docker build -f server/control/Dockerfile -t cg-control:dev .
docker build -f server/mcp/Dockerfile -t cg-mcp:dev .
```

These images require operator-provided authentication and deployment configuration. Supply independently verified SSH host keys before authorizing any SSH operations. The checked-in host-key file is an empty template, not a trust list.
