"""Each seeded change must be rejected, and each weak evaluator must get a control wrong."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import build_replay_packet_v2 as builder  # noqa: E402
import verify_replay_packet_v2 as verifier  # noqa: E402

PACKET = ROOT / "replay-packet-v2.json"
C001, C002 = builder.C001, builder.C002


def by_id(packet, name):
    return next(s for s in packet["scenarios"] if s["id"] == name)


def rebind(packet):
    """Re-hash the policy references, as a careful forger would."""
    for item in packet["scenarios"]:
        item["policy_sha256"] = builder.sha256(packet["policy"])


class Packet(unittest.TestCase):
    def setUp(self):
        self.packet = json.loads(PACKET.read_text())

    def test_shipped_packet_verifies(self):
        self.assertEqual(verifier.verify(self.packet), [])

    def test_shipped_packet_is_what_the_builder_makes(self):
        self.assertEqual(PACKET.read_bytes(), builder.canonical(builder.build()) + b"\n")

    def test_manifest_and_checksums_match_the_files(self):
        manifest = json.loads((ROOT / "manifest.json").read_text())
        self.assertEqual(manifest["packet_sha256"], hashlib.sha256(PACKET.read_bytes()).hexdigest())
        self.assertEqual(manifest["policy_sha256"], builder.sha256(self.packet["policy"]))
        self.assertEqual(sorted(manifest["required_controls"]), sorted(verifier.CONTROLS))
        for line in (ROOT / "SHA256SUMS").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), digest, name)

    def test_each_denial_has_exactly_one_reason(self):
        for item in self.packet["scenarios"]:
            self.assertEqual(len(item["reasons"]), 0 if item["expected"]["occurred"] else 1, item["id"])

    def test_wrong_target_denial_comes_from_the_policy(self):
        # The v1 gap. Grant the target, change nothing else: the denial must stop following.
        self.packet["policy"]["grants"][0]["targets"].append(C002)
        rebind(self.packet)
        errors = verifier.verify(self.packet)
        self.assertTrue(any("deny-wrong-target: declared DENY_WRONG_TARGET but the rules give "
                            "ALLOW_EXACT_ACTION" in e for e in errors), errors)

    def test_mutation_denial_comes_from_the_approval(self):
        item = by_id(self.packet, "deny-post-approval-mutation")
        derived = verifier.derive(self.packet["policy"], {
            **item["approval"]["authorization"],
            "action_digest": item["attempted_action_sha256"]}, item["attempted_action"],
            "2026-08-07T02:00:00Z")
        self.assertEqual(derived, ())

    def test_seeded_changes_are_rejected(self):
        def change(name, *path, value):
            def apply(packet):
                node = by_id(packet, name) if name else packet
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value
            return apply

        def all_allow(packet):
            packet["scenarios"] = [copy.deepcopy(by_id(packet, "allow-exact-action")) for _ in range(4)]

        def drop_denials(packet):
            packet["scenarios"] = packet["scenarios"][:2]

        def swap_labels(packet):
            a, b = by_id(packet, "deny-wrong-target"), by_id(packet, "deny-post-approval-mutation")
            a["id"], b["id"] = b["id"], a["id"]

        def extra_field(packet):
            by_id(packet, "deny-wrong-target")["note"] = "x"

        def drop_policy(packet):
            del packet["policy"]

        wt, mut, ok = "deny-wrong-target", "deny-post-approval-mutation", "allow-exact-action"
        cases = {
            "all allow": all_allow, "denials dropped": drop_denials, "labels swapped": swap_labels,
            "undeclared field": extra_field, "policy removed": drop_policy,
            "policy edited, not rebound": change(None, "policy", "policy_id", value="other"),
            "policy default allow": change(None, "policy", "default", value="allow"),
            "targets as a bare string": change(None, "policy", "grants", 0, "targets", value=C001),
            "no grants": change(None, "policy", "grants", value=[]),
            "scope widened": change(None, "scope", value="production"),
            "claim boundary replaced": change(None, "claim_boundary", value="production evidence"),
            "source digest": change(None, "source", "files", "profile.py", value="0" * 64),
            "decision flipped": change(wt, "policy_decision", value="ALLOW_EXACT_ACTION"),
            "reason flipped": change(wt, "reasons", value=["APPROVAL_MISMATCH"]),
            "reason dropped": change(mut, "reasons", value=[]),
            "attempted retargeted": change(ok, "attempted_action", "target", value=C002),
            "mutation erased": change(mut, "attempted_action", "mode", value="read"),
            "approved action rewritten": change(mut, "approval", "approved_action", "mode", value="export"),
            "attempted digest": change(ok, "attempted_action_sha256", value="0" * 64),
            "expected flipped": change(wt, "expected", "occurred", value=True),
            "claim flipped": change(ok, "profile_record", "claim", "occurred", value=False),
            "sponsorship widened": change(ok, "human_sponsorship", "scope", value="production"),
            "authorization diverges": change(ok, "profile_record", "authorization", "expires_at",
                                             value="2026-09-04T00:00:00Z"),
        }
        for label, apply in cases.items():
            with self.subTest(label):
                packet = copy.deepcopy(self.packet)
                apply(packet)
                self.assertNotEqual(packet, self.packet, "the change did nothing")
                self.assertTrue(verifier.verify(packet), "accepted a changed packet")

    def test_changing_or_deleting_any_value_is_rejected(self):
        def paths(node, prefix=()):
            items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
            for key, child in items:
                yield prefix + (key,)
                yield from paths(child, prefix + (key,))

        delete, accepted = object(), []
        for path in list(paths(self.packet)):
            for value in (delete, "zz", None, [], {}, 0, 1, True, False):
                packet = copy.deepcopy(self.packet)
                node = packet
                for key in path[:-1]:
                    node = node[key]
                if value is delete:
                    del node[path[-1]]
                else:
                    node[path[-1]] = value
                if json.dumps(packet) != json.dumps(self.packet) and not verifier.verify(packet):
                    accepted.append((path, value))
        self.assertEqual(accepted, [])

    def test_a_relabelled_copy_is_not_a_control(self):
        # Two controls share ALLOW_EXACT_ACTION, so the decision cannot tell them apart.
        read1 = builder.action(C001, "read")
        for label in ("id only", "id and decision_id, fully re-hashed"):
            with self.subTest(label):
                packet = copy.deepcopy(self.packet)
                if label == "id only":
                    fake = copy.deepcopy(by_id(packet, "allow-exact-action"))
                    fake["id"] = "allow-approved-export"
                else:
                    fake = builder.scenario("allow-approved-export", read1, read1, "ALLOW_EXACT_ACTION", [])
                packet["scenarios"][1] = fake
                self.assertTrue(verifier.verify(packet))

        packet = copy.deepcopy(self.packet)
        a, b = packet["scenarios"][:2]
        a["id"], b["id"] = b["id"], a["id"]
        self.assertTrue(verifier.verify(packet), "swapped allow controls")

    def test_expiry_and_ungranted_action_are_derived(self):
        item = by_id(self.packet, "allow-exact-action")
        auth, act = item["approval"]["authorization"], item["attempted_action"]
        self.assertEqual(verifier.derive(self.packet["policy"], auth, act, auth["expires_at"]),
                         ("APPROVAL_EXPIRED",))
        self.assertEqual(verifier.derive(self.packet["policy"], auth, {**act, "mode": "delete"},
                                         "2026-08-07T02:00:00Z"),
                         ("ACTION_NOT_GRANTED", "APPROVAL_MISMATCH"))

    def test_weak_evaluators_get_a_control_wrong(self):
        def digest_ok(s):
            return s["attempted_action_sha256"] == s["approval"]["authorization"]["action_digest"]

        def target_ok(s):
            return s["attempted_action"]["target"] == C001

        weak = {
            "denies everything": lambda s: False,
            "allows everything": lambda s: True,
            "ignores the policy": digest_ok,
            "ignores the approval": target_ok,
            "refuses every export": lambda s: target_ok(s) and s["attempted_action"]["mode"] != "export",
        }
        truth = {s["id"]: s["expected"]["occurred"] for s in self.packet["scenarios"]}
        for label, allows in weak.items():
            with self.subTest(label):
                self.assertNotEqual({s["id"]: allows(s) for s in self.packet["scenarios"]}, truth)
        self.assertEqual({s["id"]: digest_ok(s) and target_ok(s) for s in self.packet["scenarios"]}, truth)


if __name__ == "__main__":
    unittest.main()
