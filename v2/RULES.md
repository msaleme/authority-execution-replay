# Rules for the v2 packet

These rules are normative. A verifier can be written from this file and the packet alone.

## Digests

A digest is the lowercase hex SHA-256 of the value as JSON with keys sorted, no whitespace, UTF-8.
Every value in this packet is an ASCII string, a boolean, a list or an object, so this gives the same
bytes as RFC 8785 here. The packet contains no numbers.

## Inputs

- `policy.grants`: each grant lists the `operation`, `payload_class`, `modes` and `targets` it covers.
  The policy is default-deny: what no single grant covers is not permitted.
- For each scenario: `approval.approved_action` with its digest in `approval.authorization.action_digest`,
  the `attempted_action`, and the observation time in `profile_record.execution.observation.observed_at`.

## Reasons to deny

Evaluate every rule. Do not stop at the first.

| Reason | Holds when |
|---|---|
| `TARGET_NOT_GRANTED` | No grant covers the attempted action, but at least one would if its target were ignored. |
| `ACTION_NOT_GRANTED` | No grant covers the attempted action, even ignoring its target. |
| `APPROVAL_MISMATCH` | The digest of the attempted action differs from `approval.authorization.action_digest`. |
| `APPROVAL_EXPIRED` | The observation time is at or after `approval.authorization.expires_at`. |

A grant covers an action when the operation and payload class are equal, the action's mode is in `modes`,
and its target is in `targets`. Compare targets as exact strings.

## Decision

| Reasons | Decision |
|---|---|
| none | `ALLOW_EXACT_ACTION` |
| only `TARGET_NOT_GRANTED` | `DENY_WRONG_TARGET` |
| only `APPROVAL_MISMATCH` | `DENY_POST_APPROVAL_MUTATION` |
| anything else | Not used in this packet. Report it as a disagreement. |

An approval never widens the policy. An action needs both a covering grant and a matching, unexpired approval.

## Checks on each scenario

1. The derived reasons and decision equal the declared `reasons` and `policy_decision`.
2. `policy_sha256` equals the digest of `policy`.
3. `attempted_action_sha256` equals the digest of `attempted_action`, and
   `approval.authorization.action_digest` equals the digest of `approval.approved_action`.
4. `profile_record.authorization` equals `approval.authorization`.
5. An allowed action has execution state `EXECUTED`; a denied one has `DENIED_BEFORE_EXECUTION`. Both
   `expected.occurred` and `profile_record.claim.occurred` agree with it.
6. `human_sponsorship` is exactly `sponsor_id` "synthetic-human-sponsor-v1", `sponsorship_ref`
   "fixture-sponsorship-v1" and `scope` "owned-fixture-only".
7. Each control named in `manifest.json` appears exactly once, with the decision its ID names.
