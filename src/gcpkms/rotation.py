"""GCP KMS key ring rotation: lifecycle states, primary selection and scheduling."""

from __future__ import annotations

import re

ERROR = "invalid gcp kms key ring request"
STAGES = ("keyring", "versions", "states", "primary", "rotation", "verdict")
STATES = ("ENABLED", "DISABLED", "DESTROYED", "DESTROY_SCHEDULED")
ALGORITHMS = (
    "GOOGLE_SYMMETRIC_ENCRYPTION",
    "RSA_SIGN_PKCS1_2048_SHA256",
    "EC_SIGN_P256_SHA256",
)
SYMMETRIC = "GOOGLE_SYMMETRIC_ENCRYPTION"
MAX_VERSIONS = 8
MAX_AGE = 10**10
MIN_PERIOD = 1
MAX_PERIOD = 31536000
NAME = re.compile(r"^projects/[a-z0-9-]{1,32}/locations/[a-z0-9-]{1,32}/keyRings/[A-Za-z0-9_-]{1,32}$")


def _text(value, limit=128):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def profile():
    """Report the vocabulary, the budgets and the stage order."""
    return {
        "stages": list(STAGES),
        "states": list(STATES),
        "algorithms": list(ALGORITHMS),
        "max_versions": MAX_VERSIONS,
        "min_period": MIN_PERIOD,
        "max_period": MAX_PERIOD,
    }


def parse_keyring(keyring):
    """Validate the key ring envelope and the version list."""
    if not isinstance(keyring, dict):
        raise ValueError(ERROR)
    if set(keyring) != {"name", "rotation_period", "versions"}:
        raise ValueError(ERROR)
    name = _text(keyring["name"], 200)
    if NAME.fullmatch(name) is None:
        raise ValueError(ERROR)
    period = keyring["rotation_period"]
    if period is not None:
        _count(period, MIN_PERIOD, MAX_PERIOD)
    raw = keyring["versions"]
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_VERSIONS:
        raise ValueError(ERROR)
    versions = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if set(item) != {"id", "state", "algorithm", "created", "destroy_time", "primary"}:
            raise ValueError(ERROR)
        ident = _count(item["id"], 1, 10**6)
        state = item["state"]
        if state not in STATES:
            raise ValueError(ERROR)
        algorithm = item["algorithm"]
        if algorithm not in ALGORITHMS:
            raise ValueError(ERROR)
        created = _count(item["created"], 1, MAX_AGE)
        destroy_time = item["destroy_time"]
        if destroy_time is not None:
            destroy_time = _count(destroy_time, 1, MAX_AGE)
        primary = item["primary"]
        if not isinstance(primary, bool):
            raise ValueError(ERROR)
        versions.append(
            {
                "id": ident,
                "state": state,
                "algorithm": algorithm,
                "created": created,
                "destroy_time": destroy_time,
                "primary": primary,
            }
        )
    versions.sort(key=lambda record: record["id"])
    return {
        "state": "keyring",
        "stage": "keyring",
        "stages": list(STAGES[:1]),
        "name": name,
        "rotation_period": period,
        "versions": versions,
    }


def check_versions(state):
    """Validate version uniqueness, lifecycle windows and the usable set."""
    if state.get("state") != "keyring":
        return state
    versions = state["versions"]
    identifiers = [item["id"] for item in versions]
    for item in versions:
        if item["state"] in ("DESTROYED", "DESTROY_SCHEDULED"):
            pass
        elif item["destroy_time"] is not None:
            raise ValueError(ERROR)
    usable = sorted(
        item["id"] for item in versions if item["state"] in ("ENABLED", "DESTROY_SCHEDULED")
    )
    out = dict(state)
    out["usable"] = usable
    out["state"] = "states"
    out["stage"] = "states"
    out["stages"] = list(STAGES[:2])
    return out


def select_primary(state):
    """Require exactly one enabled primary, and the highest usable version."""
    if state.get("state") != "states":
        return state
    flagged = [item for item in state["versions"] if item["primary"]]
    if not flagged:
        raise ValueError(ERROR)
    primary = flagged[0]
    if not state["usable"] or primary["id"] != min(state["usable"]):
        raise ValueError(ERROR)
    out = dict(state)
    out["primary_version"] = primary
    out["state"] = "primary"
    out["stage"] = "primary"
    out["stages"] = list(STAGES[:4])
    return out


def schedule_rotation(state, now):
    """Report whether the primary version is due for rotation."""
    if state.get("state") != "primary":
        return state
    _count(now, 0, MAX_AGE)
    primary = state["primary_version"]
    period = state["rotation_period"]
    symmetric = primary["algorithm"] == SYMMETRIC
    out = dict(state)
    if period is None:
        out["due"] = False
        out["action"] = "manual"
        out["next_version"] = None
        out["next_rotation"] = None
    else:
        due = now > primary["created"] + period
        out["due"] = due
        out["action"] = "rotate" if due else "none"
        out["next_version"] = len(state["versions"]) + 1 if due else None
        out["next_rotation"] = primary["created"] + period
    out["state"] = "rotation"
    out["stage"] = "rotation"
    out["stages"] = list(STAGES[:5])
    return out


def _render(state, versions):
    return {
        "name": state["name"],
        "rotation_period": state["rotation_period"],
        "versions": [dict(item) for item in versions],
    }


def apply_rotation(keyring, now):
    """Return the key ring with one new primary version when rotation is due."""
    try:
        parsed = parse_keyring(keyring)
    except ValueError:
        return _reject("keyring", "keyring_malformed")
    try:
        checked = check_versions(parsed)
    except ValueError:
        return _reject("versions", "version_refused")
    try:
        primary = select_primary(checked)
    except ValueError:
        return _reject("primary", "primary_refused")
    try:
        plan = schedule_rotation(primary, now)
    except ValueError:
        return _reject("rotation", "rotation_refused")
    if plan["due"]:
        versions = [dict(item, primary=False) for item in checked["versions"]]
        versions.append(
            {
                "id": plan["next_version"],
                "state": "ENABLED",
                "algorithm": primary["primary_version"]["algorithm"],
                "created": now,
                "destroy_time": None,
                "primary": True,
            }
        )
    else:
        versions = [dict(item, primary=False) for item in checked["versions"]]
    return {
        "state": "applied",
        "stage": "verdict",
        "reason": plan["action"],
        "stages": list(STAGES),
        "rotated": plan["due"],
        "next_version": plan["next_version"],
        "keyring": _render(checked, versions),
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "rotated": False,
        "next_version": None,
        "keyring": None,
        "primary": 0,
        "usable": [],
        "due": False,
        "action": "",
    }


def run_audit(keyring, now):
    """Walk key ring, versions, states, primary, rotation and verdict."""
    try:
        parsed = parse_keyring(keyring)
    except ValueError:
        return _reject("keyring", "keyring_malformed")
    try:
        checked = check_versions(parsed)
    except ValueError:
        return _reject("versions", "version_refused")
    try:
        primary = select_primary(checked)
    except ValueError:
        return _reject("primary", "primary_refused")
    try:
        plan = schedule_rotation(primary, now)
    except ValueError:
        return _reject("rotation", "rotation_refused")
    return {
        "state": "audited",
        "stage": "verdict",
        "reason": plan["action"],
        "stages": list(STAGES),
        "primary": plan["primary_version"]["id"],
        "usable": list(plan["usable"]),
        "due": plan["due"],
        "action": plan["action"],
        "next_version": plan["next_version"],
        "next_rotation": plan["next_rotation"],
        "algorithm": plan["primary_version"]["algorithm"],
    }