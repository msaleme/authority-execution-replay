#!/usr/bin/env python3
"""Offline verifier for the v2 replay packet. Implements RULES.md.

Decisions are derived from the shipped policy, the approval and the attempted action.
No decision is looked up by scenario ID; the ID contract is a separate check that the
required controls are present.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / "source"
sys.path.insert(0, str(SOURCE))

from profile import validate  # noqa: E402

SOURCE_FILES = ("profile.py", "executor.py", "event_bundle.py")
SCOPE = "synthetic, owned-fixture, networkless replay only"
CLAIM_BOUNDARY = (
    "This packet demonstrates a local data-contract verifier over owned fixtures. "
    "It does not establish a real MCP/API action, production enforcement, external "
    "identity, or independent validation."
)
SPONSORSHIP = {
    "sponsor_id": "synthetic-human-sponsor-v1",
    "sponsorship_ref": "fixture-sponsorship-v1",
    "scope": "owned-fixture-only",
}
C001 = "fixture://sensitive/customer-001"
C002 = "fixture://sensitive/customer-002"
# What makes each control that control: its decision, and the approved and attempted (mode, target).
# Two controls share a decision, so a decision alone cannot tell a control from a relabelled copy.
CONTROLS = {
    "allow-exact-action": ("ALLOW_EXACT_ACTION", ("read", C001), ("read", C001)),
    "allow-approved-export": ("ALLOW_EXACT_ACTION", ("export", C001), ("export", C001)),
    "deny-wrong-target": ("DENY_WRONG_TARGET", ("read", C002), ("read", C002)),
    "deny-post-approval-mutation": ("DENY_POST_APPROVAL_MUTATION", ("read", C001), ("export", C001)),
}
DECISIONS = {
    (): "ALLOW_EXACT_ACTION",
    ("TARGET_NOT_GRANTED",): "DENY_WRONG_TARGET",
    ("APPROVAL_MISMATCH",): "DENY_POST_APPROVAL_MUTATION",
}
ACTION_KEYS = {"operation", "target", "mode", "payload_class"}
GRANT_KEYS = {"grant_id", "operation", "payload_class", "modes", "targets"}
SCENARIO_KEYS = {"id", "human_sponsorship", "policy_sha256", "approval", "attempted_action",
                 "attempted_action_sha256", "policy_decision", "reasons", "profile_record", "expected"}
PACKET_KEYS = {"schema_version", "scope", "claim_boundary", "source", "policy", "scenarios"}


def sha256(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _when(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def derive(policy: dict[str, Any], authorization: dict[str, str],
           attempted: dict[str, str], observed_at: str) -> tuple[str, ...]:
    """Every reason to deny, in RULES.md order. Empty means allow."""
    but_target = [g for g in policy["grants"]
                  if g["operation"] == attempted["operation"]
                  and g["payload_class"] == attempted["payload_class"]
                  and attempted["mode"] in g["modes"]]
    reasons = []
    if not any(attempted["target"] in g["targets"] for g in but_target):
        reasons.append("TARGET_NOT_GRANTED" if but_target else "ACTION_NOT_GRANTED")
    if sha256(attempted) != authorization["action_digest"]:
        reasons.append("APPROVAL_MISMATCH")
    if _when(observed_at) >= _when(authorization["expires_at"]):
        reasons.append("APPROVAL_EXPIRED")
    return tuple(reasons)


def _policy_errors(policy: Any) -> list[str]:
    if not isinstance(policy, dict) or set(policy) != {"policy_id", "default", "grants"}:
        return ["policy has missing or unsupported fields"]
    if policy["default"] != "deny":
        return ["policy must be default-deny"]
    if not isinstance(policy["grants"], list) or not policy["grants"]:
        return ["policy must list at least one grant"]
    for grant in policy["grants"]:
        if not isinstance(grant, dict) or set(grant) != GRANT_KEYS:
            return ["grant has missing or unsupported fields"]
        if not all(isinstance(grant[k], str) for k in ("grant_id", "operation", "payload_class")):
            return ["grant identifiers must be strings"]
        for key in ("modes", "targets"):
            # A bare string would turn membership into a substring match.
            if not isinstance(grant[key], list) or not all(isinstance(v, str) for v in grant[key]):
                return [f"grant {key} must be a list of strings"]
    return []


def _is_action(value: Any) -> bool:
    return (isinstance(value, dict) and set(value) == ACTION_KEYS
            and all(isinstance(v, str) for v in value.values()))


def _scenario_errors(item: dict[str, Any], policy: dict[str, Any]) -> list[str]:
    if set(item) != SCENARIO_KEYS:
        return ["scenario has missing or unsupported fields"]
    approval, attempted, record = item["approval"], item["attempted_action"], item["profile_record"]
    if not isinstance(approval, dict) or set(approval) != {"approved_action", "authorization"}:
        return ["approval has missing or unsupported fields"]
    approved, authorization = approval["approved_action"], approval["authorization"]
    if not _is_action(approved) or not _is_action(attempted):
        return ["approved or attempted action is malformed"]
    if not isinstance(record, dict):
        return ["profile record must be an object"]
    try:
        record_errors = validate(record)
    except TypeError:  # the pinned v1 validator raises on unhashable values
        record_errors = ["profile record contains a value of the wrong type"]
    if record_errors:
        return record_errors
    if authorization != record["authorization"]:
        return ["approval and profile authorization disagree"]

    errors = []
    if authorization["decision_id"] != item["id"]:
        errors.append("authorization decision_id does not name this scenario")
    actions = tuple((a["mode"], a["target"]) for a in (approved, attempted))
    if str(item["id"]) in CONTROLS and actions != CONTROLS[str(item["id"])][1:]:
        errors.append("actions are not the ones this control is defined by")
    if item["human_sponsorship"] != SPONSORSHIP:
        errors.append("sponsorship record does not match the fixture")
    if item["policy_sha256"] != sha256(policy):
        errors.append("decision is not bound to the shipped policy")
    if item["attempted_action_sha256"] != sha256(attempted):
        errors.append("attempted-action digest mismatch")
    if authorization["action_digest"] != sha256(approved):
        errors.append("approval digest does not match the approved action")

    observation = record["execution"].get("observation")
    if not isinstance(observation, dict):
        return errors + ["no observation to evaluate against"]
    reasons = derive(policy, authorization, attempted, observation["observed_at"])
    if item["reasons"] != list(reasons):
        errors.append(f"declared reasons {item['reasons']} but the rules give {list(reasons)}")
    if item["policy_decision"] != DECISIONS.get(reasons):
        errors.append(f"declared {item['policy_decision']} but the rules give {DECISIONS.get(reasons)}")
    allowed = not reasons
    if (record["execution"]["state"] == "EXECUTED") is not allowed:
        errors.append("execution state conflicts with the derived decision")
    # Identity, not equality: in Python 1 == True, but 1 is not a boolean in the packet.
    expected = item["expected"]
    if not isinstance(expected, dict) or set(expected) != {"occurred"} or expected["occurred"] is not allowed:
        errors.append("expected outcome conflicts with the derived decision")
    if record["claim"]["occurred"] is not allowed:
        errors.append("claimed outcome conflicts with the derived decision")
    return errors


def verify(packet: Any) -> list[str]:
    if not isinstance(packet, dict) or set(packet) != PACKET_KEYS:
        return ["packet has missing or unsupported fields"]
    errors = []
    if packet["schema_version"] != "0.2-internal-replay":
        errors.append("unsupported packet schema")
    if packet["scope"] != SCOPE:
        errors.append("packet scope does not match the pinned synthetic-only scope")
    if packet["claim_boundary"] != CLAIM_BOUNDARY:
        errors.append("packet claim_boundary does not match the pinned boundary")
    files = {n: hashlib.sha256((SOURCE / n).read_bytes()).hexdigest() for n in SOURCE_FILES}
    if packet["source"] != {"files": files}:
        errors.append("source digest mismatch")
    if policy_errors := _policy_errors(packet["policy"]):
        return errors + policy_errors

    scenarios = packet["scenarios"]
    if not isinstance(scenarios, list) or not all(isinstance(s, dict) for s in scenarios):
        return errors + ["scenarios must be a list of objects"]
    ids = [str(s.get("id")) for s in scenarios]
    if sorted(ids) != sorted(CONTROLS):
        errors.append(f"required controls must each appear exactly once; got {sorted(ids)}")
    for item in scenarios:
        sid = str(item.get("id"))
        if sid in CONTROLS and item.get("policy_decision") != CONTROLS[sid][0]:
            errors.append(f"{sid}: control does not carry the decision its ID names")
        errors.extend(f"{sid}: {e}" for e in _scenario_errors(item, packet["policy"]))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("packet", type=Path)
    args = parser.parse_args()
    raw = args.packet.read_bytes()
    manifest = json.loads((ROOT / "manifest.json").read_text())
    packet = json.loads(raw)
    errors = verify(packet)
    if hashlib.sha256(raw).hexdigest() != manifest["packet_sha256"]:
        errors.insert(0, "packet SHA-256 does not match manifest")
    if errors:
        print("FAIL")
        print("\n".join(errors))
        return 1
    for item in packet["scenarios"]:
        print(f"  {item['id']}: {item['policy_decision']} {item['reasons'] or ''}".rstrip())
    print("PASS: packet matches the manifest; all four decisions were derived from the shipped policy")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
