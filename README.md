# CG MCP Cloud

**Connect AI agents to your infrastructure — on your terms.**

CG MCP Cloud is a self-hosted Model Context Protocol (MCP) gateway designed to connect AI assistants and coding agents to authorized computers and servers. Its goal is to make infrastructure automation practical while keeping access policies, credentials, and operational control with the operator.

## Project goals

- Connect MCP-compatible assistants to approved infrastructure.
- Support controlled remote operations and diagnostics.
- Separate permission decisions from AI-driven execution.
- Keep credentials and deployment-specific data outside the public source tree.
- Provide a foundation for integrations, testing, and community contributions.

## Contributing

We welcome reproducible bug reports, integration proposals, documentation improvements, and pull requests. Please use synthetic examples and never include real credentials, addresses, device inventories, or private logs.

## Security

Deploy only on infrastructure you own or are authorized to administer. Review the access policy before enabling remote tools. Do not expose a deployment to untrusted clients without appropriate authentication and transport security.

## Русская версия

CG MCP Cloud — самостоятельно развёртываемый MCP-шлюз, связывающий ИИ-ассистентов и программных агентов с разрешёнными компьютерами и серверами. Основная идея — автоматизация инфраструктуры под контролем владельца, с управляемыми разрешениями и без передачи закрытых данных в публичный репозиторий.

Проект открыт для обсуждения архитектуры, исправлений, новых интеграций и совместного развития.

## Initial public source release (pending)

The public source snapshot is being prepared for community review and collaboration; the files described below are not yet published. It is not a preconfigured production installation. All deployed credentials, private endpoint settings, and device inventories are intentionally absent. Local worker routes are disabled by default; configure them explicitly for your own environment.

Build the two server images from the repository root:

```sh
docker build -f server/control/Dockerfile -t cg-control:dev .
docker build -f server/mcp/Dockerfile -t cg-mcp:dev .
```

These images require operator-provided authentication and deployment configuration. Supply independently verified SSH host keys before authorizing any SSH operations. The checked-in host-key file is an empty template, not a trust list.
