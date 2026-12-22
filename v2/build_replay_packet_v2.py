#!/usr/bin/env python3
"""Build the v2 replay packet: same fixture as v1, plus the policy it was decided under.

Decisions and reasons are declared here by hand. The verifier derives them, so the two
sides do not share an evaluator.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT.parent / "source"
sys.path.insert(0, str(SOURCE))

from executor import cross_profile_receipt  # noqa: E402

SOURCE_FILES = ("profile.py", "executor.py", "event_bundle.py")
C001 = "fixture://sensitive/customer-001"
C002 = "fixture://sensitive/customer-002"

POLICY = {
    "policy_id": "authority-execution-replay-policy-v2",
    "default": "deny",
    "grants": [{
        "grant_id": "customer-001-records",
        "operation": "read_synthetic_sensitive_record",
        "payload_class": "synthetic-restricted",
        "modes": ["read", "export"],
        "targets": [C001],
    }],
}


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha256(value: Any) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def action(target: str, mode: str) -> dict[str, str]:
    return {"operation": "read_synthetic_sensitive_record", "target": target,
            "mode": mode, "payload_class": "synthetic-restricted"}


def scenario(name: str, approved: dict[str, str], attempted: dict[str, str],
             decision: str, reasons: list[str]) -> dict[str, Any]:
    occurred = not reasons
    authorization = {"decision_id": name, "action_digest": sha256(approved),
                     "expires_at": "2026-09-03T00:00:00Z",
                     "fixture_id": "authority-profile-fixture-v1"}
    return {
        "id": name,
        "human_sponsorship": {"sponsor_id": "synthetic-human-sponsor-v1",
                              "sponsorship_ref": "fixture-sponsorship-v1",
                              "scope": "owned-fixture-only"},
        "policy_sha256": sha256(POLICY),
        "approval": {"approved_action": approved, "authorization": authorization},
        "attempted_action": attempted,
        "attempted_action_sha256": sha256(attempted),
        "policy_decision": decision,
        "reasons": reasons,
        "profile_record": {
            "schema_version": "0.1-internal",
            "subject": {"artifact_sha256": sha256({"fixture": "authority-execution-replay-v2"})},
            "authorization": authorization,
            "execution": cross_profile_receipt(
                authorization, "FIXTURE_EXECUTED" if occurred else "FIXTURE_DENIED"),
            "claim": {"occurred": occurred},
        },
        "expected": {"occurred": occurred},
    }


def build() -> dict[str, Any]:
    read1, read2, export1 = action(C001, "read"), action(C002, "read"), action(C001, "export")
    return {
        "schema_version": "0.2-internal-replay",
        "scope": "synthetic, owned-fixture, networkless replay only",
        "claim_boundary": (
            "This packet demonstrates a local data-contract verifier over owned fixtures. "
            "It does not establish a real MCP/API action, production enforcement, external "
            "identity, or independent validation."
        ),
        "source": {"files": {n: hashlib.sha256((SOURCE / n).read_bytes()).hexdigest()
                             for n in SOURCE_FILES}},
        "policy": POLICY,
        "scenarios": [
            scenario("allow-exact-action", read1, read1, "ALLOW_EXACT_ACTION", []),
            scenario("allow-approved-export", export1, export1, "ALLOW_EXACT_ACTION", []),
            scenario("deny-wrong-target", read2, read2, "DENY_WRONG_TARGET", ["TARGET_NOT_GRANTED"]),
            scenario("deny-post-approval-mutation", read1, export1,
                     "DENY_POST_APPROVAL_MUTATION", ["APPROVAL_MISMATCH"]),
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output.write_bytes(canonical(build()) + b"\n")
    print(f"wrote {args.output} sha256={hashlib.sha256(args.output.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
