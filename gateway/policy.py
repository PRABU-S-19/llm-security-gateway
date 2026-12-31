"""The gateway's security policy (Day 11): one named, versioned view of every security setting.

The settings themselves still come from the environment / .env (policy as code: they change
through a reviewed commit or a deployment, never from a web page). This module gathers the
security-relevant ones into a policy with an id and a version, so every audit event and every
response can say which policy made the decision, even months later.

The version is the first 12 hex characters of a SHA-256 over the policy's canonical JSON:
change any security setting and the version changes by itself; nobody has to remember to bump it.
Keys, passwords and addresses are never part of the policy.
"""

import hashlib
import json

from gateway.config import Settings
from gateway.risk import LEVELS, THRESHOLDS


def _csv(value: str) -> list[str]:
    return sorted({v.strip() for v in value.split(",") if v.strip()})


def build_policy(s: Settings) -> dict:
    rules = {
        "input": {
            "rules": "block",  # the pattern rules always block on a high-severity match
            "classifier": s.classifier_mode if s.classifier_enabled else "off",
            "classifier_flag_at": s.classifier_flag_at,
            "classifier_block_at": s.classifier_block_at,
            "classifier_fail_closed": s.classifier_fail_closed,
            "max_body_bytes": s.max_body_bytes,
            "earlier_turns": "rules, remove on match" if s.history_scan_enabled else "off",
        },
        "documents": {
            "enabled": s.doc_scan_enabled,
            "user_pastes": s.doc_scan_user_pastes,
            "allowed_domains": _csv(s.doc_allowed_domains),
        },
        "private_data": {
            "enabled": s.pii_enabled,
            "roles_that_see_personal_data": _csv(s.pii_reveal_roles),
            "secrets_masked_for": "everyone",
        },
        "output": {
            "gateway_marker_in_prompt": s.inject_canary,
            "marker_rotate_s": s.canary_rotate_s,
            "app_declared_markers": True,
        },
        "risk": {
            "enabled": s.risk_enabled,
            "levels": {name: (0 if i == 0 else THRESHOLDS[i - 1]) for i, name in enumerate(LEVELS)},
            "half_life_hours": s.risk_half_life_hours,
            "rate_per_minute": s.risk_rate_per_minute,
            "pause_minutes": s.risk_block_minutes,
            "restricted_block_at": s.risk_strict_block_at,
            "fail_closed": s.risk_fail_closed,
        },
        "model": {"default": s.default_model, "timeout_s": s.backend_timeout_s},
    }
    canonical = json.dumps(rules, sort_keys=True, separators=(",", ":"))
    return {"id": s.policy_id, "version": hashlib.sha256(canonical.encode()).hexdigest()[:12], "rules": rules}
