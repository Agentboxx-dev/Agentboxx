"""Offline access example for a trusted host. No network or identity service.

The host supplies current authenticated sessions, grants, a protected catalog,
public trust providers and a synchronous audit sink. Tests use synthetic maps.
Never populate these dependencies from request fields.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from agentbox.keys import KeyRef, KeyUnavailable, verify_session


@dataclass(frozen=True)
class Identity:
    tenant: str
    principal: str


@dataclass(frozen=True)
class Evidence:
    session_id: str
    log: Path
    key: KeyRef


def inspect_evidence(session, tenant, object_id, action, *, sessions, grants, catalog, trust, audit):
    """Return only a registration or receipt verdict. Never dispatch work."""
    roles = {"registered": "operator", "verify": "reader"}
    identity = sessions.get(session)
    request_id = uuid4().hex

    def record(outcome, target=None):
        # The host routes by authenticated tenant only. None is the security stream.
        audit({
            "time": datetime.now(timezone.utc).isoformat(),
            "request": request_id,
            "tenant": identity.tenant if identity else None,
            "principal": identity.principal if identity else None,
            "action": action if action in roles else "unknown",
            "resource": target.session_id if target else None,
            "outcome": outcome,
        })

    def authorized():
        return (identity is not None and identity.tenant == tenant
                and action in roles and grants.get(identity) == roles[action])

    if not authorized():
        record("denied")
        raise PermissionError("Access denied")

    target = catalog.get((identity.tenant, object_id))
    if target is None or target.key.scope != identity.tenant:
        record("denied")
        raise PermissionError("Access denied")

    # Audit errors propagate. Do not read the evidence without an allow record.
    record("allowed", target)
    result = "registered"
    if action == "verify":
        try:
            problems, _ = verify_session(
                target.log, provider=trust[identity.tenant], key_ref=target.key,
                session_id=target.session_id,
            )
        except (KeyError, KeyUnavailable, OSError, ValueError):
            problems = ["unavailable"]
        if problems:
            record("unverified", target)
            raise PermissionError("Access denied")
        result = "verified"

    if sessions.get(session) != identity or not authorized():
        record("denied", target)
        raise PermissionError("Access denied")
    record(result, target)
    return result
