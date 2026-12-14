# CG MCP Cloud

**One infrastructure layer for AI, independent of the model provider.**

CG MCP Cloud is a self-hosted Model Context Protocol (MCP) gateway designed to connect AI assistants and coding agents to authorized computers and servers. Its goal is to make infrastructure automation practical while keeping access policies, credentials, and operational control with the operator.

## Project vision

We are building a model-agnostic, self-hosted infrastructure layer that allows users to work with interchangeable cloud-hosted and locally deployed LLMs without tying their projects, knowledge, or operational workflows to a single AI provider. The aim is to preserve project context, history, and memory within infrastructure controlled by its owner, so that changing an AI model does not mean starting over.

CG MCP Cloud is intended for more than software development: the same layer can connect AI agents to authorized servers, workstations, services, applications, and other information systems, enabling controlled infrastructure management, diagnostics, and automation across different domains.

A key design principle is data sovereignty: keep sensitive information under the owner's control, minimize the data disclosed to external models, and develop centralized redaction and de-identification capabilities where appropriate. Model access and actions remain subject to operator-defined permissions. These are development goals, not a claim that every planned capability is already implemented.

## Project goals

- Connect MCP-compatible assistants to approved infrastructure.
- Support controlled remote operations and diagnostics.
- Separate permission decisions from AI-driven execution.
- Keep credentials and deployment-specific data outside the public source tree.
- Support switching between local and external AI models while preserving project context independently of the model provider.
- Extend controlled AI-assisted automation beyond coding to infrastructure and information systems.
- Develop centralized data minimization, redaction, and de-identification for external model interactions.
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

### Концепция проекта

Мы создаём независимый от поставщика ИИ инфраструктурный слой, позволяющий свободно менять внешние облачные и собственные локальные LLM, не теряя проекты, накопленные знания, историю работы и контекст. Цель — хранить рабочее пространство и память на инфраструктуре под контролем владельца, а модели использовать как взаимозаменяемые компоненты.

Проект не ограничивается программированием. Единый слой взаимодействия с ИИ предназначен для управления разрешёнными серверами, компьютерами, сервисами, приложениями и другими информационными системами, диагностики и автоматизации различных рабочих процессов.

Важный принцип — независимый контроль над данными: минимизация передачи информации внешним моделям, развитие централизованного обезличивания и удаления чувствительных сведений, управление доступом и действиями ИИ по правилам владельца. Это направление развития проекта; отдельные возможности находятся на разных стадиях реализации.

Проект открыт для обсуждения архитектуры, исправлений, новых интеграций и совместного развития. В исходники включены центральная память, индекс, MCP-запросы к памяти, память графов проектов и отдельный клиент AI Worker. Содержимое памяти и закрытые настройки не публикуются.

## Initial public source release

This is a sanitized source snapshot for community review and collaboration, not a preconfigured production installation. All deployed credentials, private endpoint settings, and device inventories are intentionally absent. Local worker routes are disabled by default; configure them explicitly for your own environment.

Build the two server images from the repository root:

```sh
docker build -f server/control/Dockerfile -t cg-control:dev .
docker build -f server/mcp/Dockerfile -t cg-mcp:dev .
```

These images require operator-provided authentication and deployment configuration. Supply independently verified SSH host keys before authorizing any SSH operations. The checked-in host-key file is an empty template, not a trust list.
