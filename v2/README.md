# Replay packet v2: the policy ships with the packet

In v1, the wrong-target denial could be reproduced only as a label. The approval matched the attempted
action, and nothing in the packet said why the target was not permitted. @VrtxOmega reported this in
their [cross-evaluation](https://github.com/VrtxOmega/veritas-agent-trust-lab/blob/d232be9e0b0680acf49c2e2e9516e08102df3c52/evidence/AUTHORITY_EXECUTION_REPLAY_CROSS_EVALUATION.md).

v2 includes the policy, the approved action in full, and the rules, so every decision can be derived.

| Control | Policy permits it? | Approval matches it? | Decision |
|---|---|---|---|
| `allow-exact-action` | yes | yes | allow |
| `allow-approved-export` | yes | yes | allow |
| `deny-wrong-target` | **no** | yes | deny |
| `deny-post-approval-mutation` | yes | **no** | deny |

Each denial has exactly one cause. The two export rows attempt the same action; only the approval
differs, so a verifier that simply refuses exports gets one of them wrong.

## To reproduce it independently

Start with [`RULES.md`](RULES.md) and `replay-packet-v2.json`. Do not read `verify_replay_packet_v2.py`
or `tests/` until your own verifier is finished. Report the packet SHA-256 from `manifest.json`, your
derived reasons and decision for every control, and anything the rules leave open.

To run ours, from this directory:

```sh
sha256sum -c SHA256SUMS
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python3 verify_replay_packet_v2.py replay-packet-v2.json
```

## Limits

- Synthetic, owned-fixture and networkless, like v1. Not a live MCP/API test, production evidence, a
  security audit, certification, endorsement or adoption claim. Class: I0, self-tested.
- The human sponsorship record is still unsigned local metadata.
- The fixture's denial event records the approved action's digest, not the attempted one. The attempted
  action is recorded in the scenario only.
- The policy is the smallest one that makes these four decisions derivable. It is not a policy language.

v1 is unchanged, and results reported against it stand.
