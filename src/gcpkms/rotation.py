"""GCP KMS key ring rotation: lifecycle states, primary selection and scheduling.

The pipeline is the six segments from the migration note:

    keyring -> versions -> states -> primary -> rotation -> verdict

``parse_keyring`` owns the key-ring envelope (name segments, period budget and
per-version record shape).  ``check_versions`` owns the version segment
(unique positive ids, ascending order) together with the state segment's
lifecycle window rules and the usable set.  ``select_primary`` enforces the
single primary marker on the highest usable version.  ``schedule_rotation``
decides manual vs. due and computes the next version number.  ``run_audit``
and ``apply_rotation`` drive the whole walk and render the verdict / the new
key ring.

Every stage function is a strict state machine transition: a state that does
not match the segment's expected incoming token is returned untouched
("越段调用原样返回").  A raised ``ValueError`` stops the walk at that segment
and the one-shot drivers return the cleared refusal envelope.
"""

from __future__ import annotations

import re

ERROR = "invalid gcp kms key ring request"

#: The six pipeline segments, in order.  The Chinese names in the migration
#: note map to these stable English tokens that form the public contract.
STAGES = ("keyring", "versions", "states", "primary", "rotation", "verdict")

#: The only four lifecycle states the service recognizes.
STATES = ("ENABLED", "DISABLED", "DESTROYED", "DESTROY_SCHEDULED")

#: Algorithms accepted by the new service.  Only the symmetric cipher rotates
#: on a schedule; every asymmetric algorithm is always manual.
ALGORITHMS = (
    "GOOGLE_SYMMETRIC_ENCRYPTION",
    "RSA_SIGN_PKCS1_2048_SHA256",
    "EC_SIGN_P256_SHA256",
)
SYMMETRIC = "GOOGLE_SYMMETRIC_ENCRYPTION"
ASYMMETRIC_ALGORITHMS = frozenset(ALGORITHMS[1:])

ENABLED = "ENABLED"
DISABLED = "DISABLED"
DESTROYED = "DESTROYED"
DESTROY_SCHEDULED = "DESTROY_SCHEDULED"
DESTROY_STATES = frozenset((DESTROYED, DESTROY_SCHEDULED))
LIVE_STATES = frozenset((ENABLED, DISABLED))

MAX_VERSIONS = 8
MAX_ID = 10**6
MAX_AGE = 10**10
MIN_PERIOD = 1
MAX_PERIOD = 31536000  # one year in seconds

# Key ring name = projects/<project>/locations/<location>/keyRings/<ring>.
# Each of the three segments has its own character set and 1..32 length limit.
NAME = re.compile(
    r"^projects/[a-z0-9-]{1,32}"
    r"/locations/[a-z0-9-]{1,32}"
    r"/keyRings/[A-Za-z0-9_-]{1,32}$"
)

# Audit action vocabulary (the note's 轮换 / 手工 / 无需).
ACTION_ROTATE = "rotate"
ACTION_MANUAL = "manual"
ACTION_NONE = "none"


def _text(value, limit=128):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    """Validate an integer second / id budget; bool is not an int here."""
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
    """Validate the key ring envelope and every version record shape.

    This is the ``keyring`` segment: it checks the three-segment name, the
    rotation-period budget (``None`` means manual) and the exact shape and
    type of each version.  It normalizes records and sorts them by id so the
    later segments always see ascending order.  Uniqueness of ids is enforced
    by the following ``versions`` segment.
    """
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

        ident = _count(item["id"], 1, MAX_ID)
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
    """Run the ``versions`` and ``states`` segments.

    Versions segment: ids are unique positive integers (positive and typed
    already by ``parse_keyring``) and the list stays ascending.

    States segment: the four lifecycle states are known (checked at parse),
    destruction-class states must carry a destruction instant while every
    other state must not; only ``ENABLED`` versions are usable for
    encrypt/decrypt and the usable ids are returned ascending.
    """
    if state.get("state") != "keyring":
        # Out-of-segment call: return the incoming state untouched.
        return state

    versions = state["versions"]

    identifiers = [item["id"] for item in versions]
    if len(set(identifiers)) != len(identifiers):
        raise ValueError(ERROR)

    for item in versions:
        if item["state"] in DESTROY_STATES:
            # 销毁类状态必须带销毁时刻。
            if item["destroy_time"] is None:
                raise ValueError(ERROR)
        elif item["state"] in LIVE_STATES:
            # 其余状态不得带销毁时刻。
            if item["destroy_time"] is not None:
                raise ValueError(ERROR)
        else:  # pragma: no cover - parse_keyring already guards the vocabulary
            raise ValueError(ERROR)

    usable = sorted(item["id"] for item in versions if item["state"] == ENABLED)

    out = dict(state)
    out["usable"] = usable
    out["state"] = "states"
    out["stage"] = "states"
    out["stages"] = list(STAGES[:2])
    return out


def select_primary(state):
    """Run the ``primary`` segment.

    Exactly one version carries the primary marker; that marker may only sit
    on an ``ENABLED`` version and the marked version must be the largest id
    among the usable (enabled) versions.  Any violation rejects the whole
    ring.
    """
    if state.get("state") != "states":
        # Out-of-segment call: return the incoming state untouched.
        return state

    versions = state["versions"]
    flagged = [item for item in versions if item["primary"]]
    if len(flagged) != 1:
        raise ValueError(ERROR)

    primary = flagged[0]
    usable = state["usable"]
    if primary["state"] != ENABLED:
        raise ValueError(ERROR)
    if not usable or primary["id"] != max(usable):
        raise ValueError(ERROR)

    out = dict(state)
    out["primary_version"] = primary
    out["state"] = "primary"
    out["stage"] = "primary"
    out["stages"] = list(STAGES[:4])
    return out


def schedule_rotation(state, now):
    """Run the ``rotation`` segment and report the plan.

    ``now`` is the call time in integer seconds; a negative (or non-integer)
    value is rejected at this segment.

    A missing period means manual rotation.  Asymmetric algorithms are always
    manual and never auto-create a version.  For a symmetric algorithm with a
    period the next rotation instant is the primary version's creation time
    plus the period; ``now`` equal to that instant is already due, as is any
    later time.  When due, the new id is the maximum of *all* existing ids
    plus one.
    """
    if state.get("state") != "primary":
        # Out-of-segment call: return the incoming state untouched (the time
        # argument is not even inspected).
        return state

    now = _count(now, 0, MAX_AGE)

    primary = state["primary_version"]
    period = state["rotation_period"]

    out = dict(state)

    if period is None or primary["algorithm"] != SYMMETRIC:
        # 周期缺省 -> 手工；非对称算法一律手工。
        out["due"] = False
        out["action"] = ACTION_MANUAL
        out["next_version"] = None
        out["next_rotation"] = None
    else:
        next_rotation = primary["created"] + period
        due = now >= next_rotation  # 等于时刻即到期，逾期更算到期
        out["next_rotation"] = next_rotation
        out["due"] = due
        out["action"] = ACTION_ROTATE if due else ACTION_NONE
        if due:
            out["next_version"] = max(item["id"] for item in state["versions"]) + 1
        else:
            out["next_version"] = None

    out["state"] = "rotation"
    out["stage"] = "rotation"
    out["stages"] = list(STAGES[:5])
    return out


def _render(name, period, versions):
    """Render the public key-ring envelope with independent record copies."""
    return {
        "name": name,
        "rotation_period": period,
        "versions": [dict(item) for item in versions],
    }


def _reject(stage, reason):
    """Cleared audit envelope for a walk stopped at ``stage``."""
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


_REJECT_REASONS = {
    "keyring": "keyring_malformed",
    "versions": "version_refused",
    "primary": "primary_refused",
    "rotation": "rotation_refused",
}


def _refusal(exc):
    stage = getattr(exc, "__stage__", "keyring")
    return _reject(stage, _REJECT_REASONS.get(stage, "request_refused"))


def _walk(keyring, now):
    """Drive the first five segments and return ``(plan, checked, primary)``.

    Raises ``ValueError`` with the failing segment attached as ``__stage__`` so
    the one-shot drivers can render the right refusal.
    """
    try:
        parsed = parse_keyring(keyring)
    except ValueError as exc:
        exc.__stage__ = "keyring"  # type: ignore[attr-defined]
        raise
    try:
        checked = check_versions(parsed)
    except ValueError as exc:
        exc.__stage__ = "versions"  # type: ignore[attr-defined]
        raise
    try:
        primary = select_primary(checked)
    except ValueError as exc:
        exc.__stage__ = "primary"  # type: ignore[attr-defined]
        raise
    try:
        plan = schedule_rotation(primary, now)
    except ValueError as exc:
        exc.__stage__ = "rotation"  # type: ignore[attr-defined]
        raise
    return plan, checked, primary


def apply_rotation(keyring, now):
    """Return the key ring with one new primary version when rotation is due.

    When the plan is not due the ring is returned unchanged (primary marker
    preserved, input never mutated), so repeated calls with the same arguments
    are identical.  On a due rotation the new version inherits the primary
    algorithm, is ``ENABLED`` and becomes the unique primary; the old primary
    is demoted to an ordinary version.
    """
    try:
        plan, checked, _primary = _walk(keyring, now)
    except ValueError as exc:
        return _refusal(exc)

    if plan["due"]:
        versions = [dict(item, primary=False) for item in checked["versions"]]
        versions.append(
            {
                "id": plan["next_version"],
                "state": ENABLED,
                "algorithm": _primary["primary_version"]["algorithm"],
                "created": now,
                "destroy_time": None,
                "primary": True,
            }
        )
        versions.sort(key=lambda record: record["id"])
    else:
        # 未到期：不改动任何版本，主版本标记原样保留。
        versions = [dict(item) for item in checked["versions"]]

    return {
        "state": "applied",
        "stage": "verdict",
        "reason": plan["action"],
        "stages": list(STAGES),
        "rotated": plan["due"],
        "next_version": plan["next_version"],
        "keyring": _render(checked["name"], checked["rotation_period"], versions),
    }


def run_audit(keyring, now):
    """Walk key ring, versions, states, primary, rotation and verdict.

    Returns the audit record with the primary id, the usable version list, the
    due flag, the action (``rotate`` / ``manual`` / ``none``) and the next
    version number.  Any segment refusal stops the walk there and returns the
    cleared refusal envelope carrying only the segments already walked.
    """
    try:
        plan, _checked, _primary = _walk(keyring, now)
    except ValueError as exc:
        return _refusal(exc)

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
