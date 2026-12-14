"""Metadata-only port of AI-Agent 3.0 SshCredentialVaultReader.
No decryption, network access, or privilege authorization in this module.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import re

@dataclass(frozen=True)
class Credential:
    id: str
    label: str
    username: str
    scope: str = ''
    last_used_at: datetime | None = None
    last_result: str = ''
    last_target_id: str = ''
    last_host: str = ''
    last_ip: str = ''

@dataclass(frozen=True)
class Usage:
    credential_id: str
    target_id: str
    host: str
    ip: str
    purpose: str
    result: str
    used_at: datetime


def eq(a, b):
    return a.casefold() == b.casefold()


def score(item, target_id, host, username, purpose):
    scopes = [s for s in re.split(r'[,; |]+', item.scope) if s]
    def has(value):
        return any(eq(s, value) for s in scopes)
    return (20 * bool(username and eq(item.username, username))
            + 120 * has(target_id) + 100 * has(host)
            + 90 * eq(item.last_target_id, target_id)
            + 70 * eq(item.last_host, host)
            + 40 * eq(item.last_result, 'accepted')
            - 100 * eq(item.last_result, 'rejected')
            + 15 * (has(purpose) or has('ssh_login+sudo')))


def resolve_best(items, target_id, host, username, purpose='ssh_login'):
    target_id, host, username = ((s or '').strip() for s in (target_id, host, username))
    candidates = [(score(x, target_id, host, username, purpose), x) for x in items
                  if not username or eq(x.username, username)]
    candidates.sort(key=lambda p: (p[0], p[1].last_used_at or datetime.min.replace(tzinfo=timezone.utc)), reverse=True)
    if not candidates:
        return None
    top, item = candidates[0]
    if len(candidates) == 1:
        return item if top >= 0 else None
    return item if top > 0 and top != candidates[1][0] else None


def same_authentication_flow(recorded, requested):
    recorded, requested = recorded.strip().casefold(), requested.strip().casefold()
    if 'sudo' in requested:
        return 'sudo' in recorded
    if 'workspace_files' in requested:
        return 'workspace_files' in recorded and 'sudo' not in recorded
    return recorded in ('ssh_login', 'ssh-key-bootstrap')


def resolve_recent_selection(items, usage, target_id, host, purpose, maximum_age=timedelta(minutes=10), *, now=None):
    target_id, host = (target_id or '').strip(), (host or '').strip()
    now = now or datetime.now(timezone.utc)
    latest = max((u for u in usage if (eq(u.target_id, target_id) or (host and eq(u.host, host)))
                  and same_authentication_flow(u.purpose, purpose)), key=lambda u: u.used_at, default=None)
    if latest is None or not eq(latest.result, 'selected') or now - latest.used_at > maximum_age:
        return None
    return next((x for x in items if x.id == latest.credential_id), None)
