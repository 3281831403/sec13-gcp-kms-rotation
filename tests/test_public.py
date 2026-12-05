"""Public smoke tests for GCP KMS key ring rotation."""

from __future__ import annotations

import pytest

from gcpkms import (
    STAGES,
    STATES,
    apply_rotation,
    check_versions,
    parse_keyring,
    profile,
    run_audit,
    schedule_rotation,
    select_primary,
)

NAME = "projects/demo/locations/global/keyRings/app"


def version(
    ident,
    state="ENABLED",
    algorithm="GOOGLE_SYMMETRIC_ENCRYPTION",
    created=1000,
    destroy_time=None,
    primary=False,
):
    return {
        "id": ident,
        "state": state,
        "algorithm": algorithm,
        "created": created,
        "destroy_time": destroy_time,
        "primary": primary,
    }


def keyring(versions, period=100):
    return {"name": NAME, "rotation_period": period, "versions": list(versions)}


def test_profile_and_keyring_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["states"] == list(STATES)
    assert front["max_versions"] == 8 and front["min_period"] == 1

    parsed = parse_keyring(keyring([version(2, primary=True), version(1)]))
    assert [item["id"] for item in parsed["versions"]] == [1, 2]
    assert parsed["state"] == "keyring" and parsed["stages"] == ["keyring"]

    with pytest.raises(ValueError):
        parse_keyring(dict(keyring([version(1)]), name="keyRings/app"))
    with pytest.raises(ValueError):
        parse_keyring(keyring([]))
    with pytest.raises(ValueError):
        parse_keyring(keyring([version(1, state="PENDING")]))
    with pytest.raises(ValueError):
        parse_keyring(keyring([version(1, algorithm="AES128")]))
    with pytest.raises(ValueError):
        parse_keyring(keyring([version(1)], period=0))
    with pytest.raises(ValueError):
        parse_keyring(keyring([version(1)] * 9))
    with pytest.raises(ValueError):
        check_versions(parse_keyring(keyring([version(1), version(1, primary=True)])))


def test_primary_selection():
    out = run_audit(keyring([version(1), version(2, primary=True)]), 1100)
    assert out["primary"] == 2 and out["usable"] == [1, 2]

    two = keyring([version(1, primary=True), version(2, primary=True)])
    with pytest.raises(ValueError):
        select_primary(check_versions(parse_keyring(two)))

    disabled = keyring([version(1), version(2, state="DISABLED", primary=True)])
    with pytest.raises(ValueError):
        select_primary(check_versions(parse_keyring(disabled)))

    stale = keyring([version(1, primary=True), version(2)])
    with pytest.raises(ValueError):
        select_primary(check_versions(parse_keyring(stale)))

    assert run_audit(keyring([version(1)]), 1100)["stage"] == "primary"


def test_rotation_boundaries_and_manual_keys():
    due = run_audit(keyring([version(1, primary=True, created=1000)]), 1100)
    assert due["action"] == "rotate" and due["due"] is True
    assert due["next_version"] == 2 and due["next_rotation"] == 1100

    early = run_audit(keyring([version(1, primary=True, created=1000)]), 1099)
    assert early["action"] == "none" and early["next_version"] is None

    manual = run_audit(
        keyring([version(1, primary=True, algorithm="RSA_SIGN_PKCS1_2048_SHA256", created=1000)]),
        5000,
    )
    assert manual["action"] == "manual" and manual["due"] is False
    assert manual["next_version"] is None and manual["next_rotation"] is None

    assert run_audit(keyring([version(1, primary=True, created=1000)], period=None), 5000)["action"] == "manual"


def test_apply_rotation_and_idempotence():
    spread = apply_rotation(
        keyring([version(1), version(5, primary=True, created=1000)], period=100), 1200
    )
    assert spread["rotated"] is True and spread["next_version"] == 6
    assert [item["id"] for item in spread["keyring"]["versions"]] == [1, 5, 6]
    assert [item["id"] for item in spread["keyring"]["versions"] if item["primary"]] == [6]
    assert spread["keyring"]["versions"][2]["created"] == 1200

    unchanged = keyring([version(1, primary=True, created=1000)], period=100)
    quiet = apply_rotation(unchanged, 1050)
    assert quiet["rotated"] is False
    assert quiet["keyring"] == unchanged


def test_refusals_and_usable_versions():
    broken = keyring([version(1), version(2, state="DESTROYED")])
    out = run_audit(broken, 1200)
    assert out["stage"] == "versions" and out["stages"] == list(STAGES[:2])
    assert out["rotated"] is False and out["usable"] == []

    scheduled = keyring(
        [
            version(1),
            version(3, state="DESTROY_SCHEDULED", destroy_time=9000),
            version(2, primary=True),
        ]
    )
    audit = run_audit(scheduled, 1100)
    assert audit["usable"] == [1, 2] and audit["primary"] == 2

    assert run_audit({"name": "bad"}, 1100)["stage"] == "keyring"
    staged = select_primary(check_versions(parse_keyring(keyring([version(1, primary=True)]))))
    with pytest.raises(ValueError):
        schedule_rotation(staged, -1)