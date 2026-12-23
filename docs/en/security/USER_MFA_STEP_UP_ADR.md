# User MFA, passkeys and action-bound step-up authentication (#278)

> **Note (0.2.0):** PQKeep supports Linux only. Windows and desktop parts described here (context menu, dialogs, menu, `pqkeepw`) are frozen until after 1.0 and kept in the branch `archive/windows-desktop` ([ADR Linux server first](../development/ADR_LINUX_SERVER_FIRST.md)).

**English** | [Deutsch](../../de/security/USER_MFA_STEP_UP_ADR.md)

> **Status: Proposed — planning only.** This ADR documents a proposed future architecture for
> optional peer-to-peer (P2P) and client/server operation. It grants **no** implementation
> approval, changes no runtime behavior, opens no port and adds no dependency. Local offline
> operation is and stays unaffected.

- **Issue:** [#278](https://github.com/SpecterAoD/pqkeep/issues/278) (labels `type:security`,
  `type:research`, `priority:P1`)
- **Baseline snapshot:** `main` commit `32a4b52609fb4f474067a4a7184b6c5effd8b00d` (recorded 2026-12-09)
- **Review ownership:** `@SpecterAoD` per `.github/CODEOWNERS` (review ownership; the issue has
  no assignees, and authorship does not imply ownership)
- **Authoritative instructions:** root `CLAUDE.md` and `docs/en/reference/SPEC.md` v2.25. A
  `SPEC/CLAUDE.md` does not exist in the repository; the planning instruction to read it
  therefore resolves to these two documents.
- **Non-goals:** TLS/mTLS/OOB pairing design (#211, #214), device-trust store (#105–#107),
  keyfile factor changes (#39), role and per-key policy definition (#212).

## 1. Evidence vocabulary

This ADR labels every factual claim. The labels follow the vocabulary used by
`SECRET_LIFETIME_TESTS.md` (section "Evidence vocabulary"):

| Label | Meaning |
|---|---|
| `Verified (source/doc)` | Backed by a concrete file and line citation recorded at the baseline commit, or by an executed test |
| `Issue statement` | Taken from a GitHub issue or issue comment, linked inline |
| `Deduction` | Derived in this ADR from cited verified facts |
| `Proposed` | A decision or artifact proposed here; not decided, not implemented |
| `Unverified/External` | Reported during planning (e.g. in the CodeRabbit plan on #278) or an external platform property that this repository has not established |

Only attack-matrix status `covered` counts as verified evidence for protection claims
(`ATTACK_TEST_MATRIX.md`, coverage table); a documented test, successful compilation or green job
is not a passed security assertion. Every `MFA-A` case below stays `Proposed` until real
can-fail evidence exists.

## 2. Current-state baseline

All items `Verified (source/doc)` at the baseline commit unless marked otherwise.

**Network posture.** The specification forbids outgoing network connections and telemetry; the
API only accepts incoming connections ([SPEC.md](../reference/SPEC.md) §1, lines 66–68). No P2P,
remote-user, or user/device authorization model exists anywhere in the SPEC.

**API authentication is transport access, not user authentication.** `pqkeep serve` binds
`127.0.0.1:8787` by default; other addresses require `--allow-remote`
([serve.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/cli/serve.rs) lines 1–4, 20, 78–83). Access uses one shared 256-bit
bearer token (`pqk1_` prefix), stored only as a SHA3-256 hash, compared in constant time;
environment-variable tokens are deliberately unsupported ([token.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/token.rs)
lines 1–9). There are no users, roles, sessions or per-request identities
([mod.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/mod.rs) lines 1–14, 109–127). The running server keeps the loaded
token hash in memory, so a token file replacement takes effect only after a restart
([serve.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/cli/serve.rs) line 84, [mod.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/mod.rs) lines 111–127);
there is no live revocation. Lockout and rate limiting are per client address, bounded and
in-memory ([guard.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/guard.rs) lines 1–19, 46–50); behind a reverse proxy all
requests share one address ([middleware.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/middleware.rs) lines 1–9).

**The factor file is not MFA.** The v2 factor file is exactly 32 random bytes used as an Argon2id
*secret input* next to the passphrase ([factor.rs](../../../src/crypto/factor.rs) lines 1–13;
[V2_DRAFT.md](../reference/V2_DRAFT.md) lines 29–37). It hardens offline guessing of a
passphrase; it does not authenticate a user to any peer and is unrelated to login or operation
approval (#39, closed).

**TPM/FIDO2 slots are reserved, not implemented.** Slot types 3 (TPM) and 4 (FIDO2) are rejected
as "unsupported" like any unknown type ([slot_v2.rs](../../../src/files/slot_v2.rs) lines 1–8;
[V2_DRAFT.md](../reference/V2_DRAFT.md) line 60). TPM/FIDO2 research on hardware-backed *key
access* lives in #89.

**Replay and revocation posture.** Valid older containers intentionally remain readable; the
format has no freshness state ([files_replay.rs](../../../tests/files_replay.rs) lines 1–2).
Re-encryption cannot revoke old copies (THREAT_MODEL lines 7–15). There is no durable
anti-rollback or atomic single-use primitive; the API guard is an in-memory bounded table
([guard.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/guard.rs) lines 46–50).

**Sandbox and platform posture.** Linux: after binding, Landlock removes file access and seccomp
forbids `execve`/`fork`/`ptrace`, network in the CLI and new sockets in the API
([API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md) line 149, [serve.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/cli/serve.rs) lines 86–92). Windows
has no equivalent sandbox (THREAT_MODEL line 13, SPEC §8a). The Debian package grants only
`/usr/bin/pqkeep` `CAP_IPC_LOCK` (SPEC v2.22 change note, line 25). MSRV is 1.88
([Cargo.toml](../../../Cargo.toml) line 5). Dependency licences must pass the `deny.toml`
allowlist; GPL/AGPL are excluded ([deny.toml](../../../deny.toml) lines 14–25).

**Documentation caveats (reported, not fixed here).** Discrepancies found during planning are
recorded as caveats; fixing them is out of scope for this documentation-only ADR:

1. The code deliberately rejects tokens from environment variables
   ([token.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/token.rs) lines 1–9), while older SPEC/API text mentions
   environment tokens; the authoritative current behavior is the code.
2. The German SPEC link in [ARCHITECTURE.md](../../../ARCHITECTURE.md) line 8 points to the
   English file (`docs/en/reference/SPEC.md`).
3. In this specification "passkey" means **passphrase** (SPEC §1 line 79). This ADR uses
   "passkey" only in the WebAuthn/FIDO2 sense (§6) to avoid deepening the clash.
4. The API guide states that every request except `/v1/health` needs the bearer token
   ([API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md) line 28), but the 404 fallback is mounted outside the protected
   router layer, so unknown routes are not token-checked
   ([mod.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/mod.rs) lines 140–154).

## 3. Ownership and dependency classification

Per the #278 instruction, referenced open issues are classified, not automatically treated as
blockers. States verified on 2026-12-09 via the GitHub API where possible.

| Issue | Scope | State | Classification | Evidence |
|---|---|---|---|---|
| #39 | Passphrase + keyfile factor for archive encryption | Closed | Completed; factor is not login MFA | [V2_DRAFT.md](../reference/V2_DRAFT.md) lines 5–10, [factor.rs](../../../src/crypto/factor.rs) lines 1–13 |
| #89 | TPM/FIDO2 hardware-backed *key access* research | Open (Backlog) | Separate scope; explicit gate **only** for follow-up 3 (passkey/FIDO2) | Issue statement; [slot_v2.rs](../../../src/files/slot_v2.rs) lines 1–8 |
| #98 | Versioned transport-neutral contracts | Open (Backlog) | Coordination link; the MFA contract should be versioned in its style, but #98 does not block this ADR | Issue statement |
| #103 | Identity / public-key trust | Closed as duplicate | Triage only; successor issues #129, #137, #147–#150 remain open and own that scope. Duplicate closure does not satisfy a prerequisite | Issue statement, `Deduction` |
| #104, #210 | Remote transport threat model, TLS | Closed as duplicates | Superseded by #214 | Issue statement |
| #105–#107 | Public-key contact trust, fingerprint verification, recovery | Open (Backlog) | Separate owner. Not device trust; reused for fingerprints/identity, sequence #105 → #106 → #107 | Issue statement |
| #211 | Optional remote TLS transport | Open (Backlog) | Separate owner; gate for any remote enablement | Issue statement |
| #212 | Authorization, per-key policy, sessions, secret-free audit | Open (Backlog) | Consumer of MFA assurance (coordination in the opposite direction); gate for follow-up 5 | Issue statement |
| #214 | Remote transport threat model | Open (Backlog) | Separate owner; owns OOB pairing; explicitly assigns user MFA to #278 | Issue statement |
| #277 | Merkle Tree Certificate research | Open (Backlog) | Research only; not a dependency of this ADR | Issue statement |

Recorded tensions (`Issue statement` / `Deduction`):

- The #278 body says work is "gated by #89, #103, #104, #211 and #212 as applicable", while the
  latest owner comment says open references are "not automatically all blockers". This ADR
  follows the comment: gates apply per follow-up as listed in §14.
- The P1/P3 label inconsistency between #211/#212 reported in the planning discussion is not
  re-verified here (`Unverified/External`); priority changes belong to their own issues.
- #278 has no assignees; review ownership follows `CODEOWNERS`, not authorship.

**Non-duplication rules.** This ADR does not redesign TLS/mTLS/pairing (#211/#214), does not
create a device-trust store (#105–#107), does not change the keyfile factor (#39), and does not
define roles or per-key policy (#212). It defines only the *assurance inputs* that #212 will
consume, and versioning of those inputs in the style of #98.

## 4. Concept separation and core invariant

All definitions `Proposed` (terminology decision of this ADR).

| Concept | Definition | Owner |
|---|---|---|
| **Device identity** | Transport-level identity of a peer or client (e.g. mTLS certificate, pairing record) | #211/#214 |
| **User identity** | A human principal mapped to registered authentication factors; not a device | this ADR (concept), follow-up 2 (interface) |
| **Authentication factor** | A verifier-side registered credential of a user (passkey, security key, TOTP) | this ADR, follow-ups 3–4 |
| **Assurance result** | The output of verifying a factor challenge for one bound operation; an input to authorization | this ADR, follow-up 2 |
| **Authorization decision** | Allow/deny for an operation given assurance, policy and roles | #212 |
| **Vault unlock** | Independent cryptographic derivation of content-encryption keys (passphrase, factor file, recipient key) | existing core, unchanged |

**Core invariant (`Proposed`, normative for all follow-ups):** an MFA assurance result never
derives, wraps, releases, or gates-by-knowledge a content encryption key. Vault unlock remains
the only path to plaintext; successful MFA never substitutes for a passphrase, factor file or
recipient key, and vice versa. Device identity (mTLS) is not user authentication; successful MFA
is not a vault decryption key.

**Mode applicability:** local offline operation requires no MFA and does not change in any way.
MFA applies only to operations of the optional future P2P and client/server modes.

## 5. Mode topology and shared contract

`Proposed`.

1. **Local offline (unchanged):** all current CLI/API behavior stays available without any
   authenticator. A failure or absence of the optional MFA stack never blocks local archive
   access.
2. **P2P:** each peer is the verifier for operations it executes. Enrollment happens through an
   out-of-band pairing flow owned by #214. Peers may have different registered factor sets.
3. **Client/server:** the server acts as verifier. The server is **never trusted with factor
   secrets**: factor private keys stay on the user's authenticator; the server stores only public
   credential data. Because a TOTP verifier must hold the shared seed, **TOTP is P2P-only**
   (each peer verifies its own operations locally) and is excluded from client/server mode.
4. Both remote modes share **one** transport-neutral contract for factor enrollment,
   challenge/assurance exchange, and the assurance input handed to authorization (#212). The
   contract is versioned (§8) in the style of #98. Enrollment and trust topology may differ per
   mode.
5. No third-party identity provider and no cloud service are required; a remote-mode failure
   never affects local operation.

## 6. Factor comparison

Comparison before any library selection, as #278 requires. All platform rows are
`Unverified/External` until follow-up 3 collects native evidence.

| Factor | Phishing resistance | Offline usable | Storage | Recovery burden | Replay | Assessment |
|---|---|---|---|---|---|---|
| WebAuthn/FIDO2 passkey with user verification | Strong (origin/RP binding) | Yes (roaming/USB; platform authenticators vary) | Backup eligible (`BE=1`, may be synced; `BS=1` = currently backed up) or device-bound (`BE=0`); a synced passkey is **not** proof of approval on one specific device | Medium: multiple registered factors needed | Assertion over the challenge digest; single-use via nonce | **Preferred** for interactive step-up |
| Hardware security key (device-bound FIDO2) | Strong | Yes, with the key present | Device-bound | Loss = enrollment recovery path | As above | Preferred where a synced passkey is unacceptable |
| Offline TOTP (optional) | Weak (shared secret, phishable) | Yes | Shared secret on verifier and authenticator | Secret material must be stored/escrowed carefully | Code is only bound to a time window; acceptable only with a verifier-side pending-challenge association (§7) | Optional second tier, **P2P only** (§5.3); never sole approval for high-risk operations |
| SMS OTP | — | — | — | — | — | **Excluded** (SS7/SIM-swap, phishing, cost) |

Platform evidence gaps to resolve in follow-up 3, each `Unverified/External`:

- Windows native WebAuthn accepts caller-supplied `clientDataJSON`; no documented platform
  binding exists between the origin/RP ID and the calling application's identity. This weakens
  origin binding for a desktop client and must be re-examined natively.
- Linux HID access to security keys depends on udev rules and device permissions; a no-admin path
  is not universal across distributions.
- The Debian package already uses `sudo`/`CAP_IPC_LOCK` (SPEC v2.22 note); any authenticator
  helper must not widen that privilege model.
- Landlock/seccomp profiles may block device, broker (e.g. `libfido2` daemons) or socket access
  for sandboxed processes ([API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md) line 149).
- MSRV 1.88 ([Cargo.toml](../../../Cargo.toml) line 5) constrains candidate crates.
- Licensing must pass the [deny.toml](../../../deny.toml) allowlist (no GPL/AGPL).

**No dependency is added by this ADR.** A search of the baseline `Cargo.lock`/vendor set shows no
WebAuthn/FIDO2 or TOTP crate; library selection is deferred to follow-up 3 after the #89 platform
review. Rust/Windows/Linux support and `#![forbid(unsafe_code)]` implications of any candidate
(FFI-based `libfido2` would need an isolated, justified module per SPEC §3.1) must be documented
before selection.

## 7. Action-bound step-up challenge contract

`Proposed` (contract design), except where marked as a standard limit.

### 7.1 Challenge fields

A step-up challenge binds **the exact operation, device, session, target and expiry**. Prose
field list with lightweight pseudo-structure (no wire format is defined here; #98 owns the
encoding envelope):

```text
challenge := version || domain_tag || operation_id || params_digest ||
             target_id || device_id || session_id || verifier_id ||
             policy_version || verifier_nonce(32) || issued_at || expires_at
```

- `version`: contract version of the challenge itself.
- `domain_tag`: ASCII domain separation (pattern: `PQKeep/mfa/stepup/v1\0`, following the
  `PQKeep/…` convention of `SIG_CONTEXT`).
- `operation_id`: the logical operation being approved (e.g. `pairing.confirm`, `key.export`,
  `vault.share`, `recovery.start`, `sync.pull`).
- `params_digest`: canonical digest (SHA3-256) over the operation parameters, so the approval
  covers exact bytes, not a description.
- `target_id`: the concrete target (device, key, archive) of the operation.
- `device_id` / `session_id`: requesting device and session within the topology of §5.
- `verifier_id`: the verifying party (peer or server) that will consume the assurance.
- `policy_version`: the assurance/policy generation under which approval is requested.
- `verifier_nonce`: 256-bit verifier-generated nonce; the fundamental single-use token.
- `issued_at` / `expires_at`: validity window.

### 7.2 Encoding

`Proposed`: length-prefixed, canonical, domain-separated binary encoding with explicit lengths
and fixed field order — following the existing patterns of
[src/sign/format.rs](../../../src/sign/format.rs) (`message()`, lines 85–98, and `push()`, lines
177–180) and the v2 header layout ([V2_DRAFT.md](../reference/V2_DRAFT.md) lines 56–71, sorted
IDs, explicit lengths). **JSON is deliberately not used** for anything that is hashed or signed,
because JSON is ambiguously formattable (same rationale as the signature format,
[format.rs](../../../src/sign/format.rs) lines 1–7). The `params_digest` must be computed over a
canonical encoding of the parameters, never over a JSON rendering.

### 7.3 Verifier rules

All `Proposed`; the last item is a verified gap.

1. **Single-use consumption** of `verifier_nonce`, atomic under concurrency (state store design
   is follow-up 2's scope; acceptance cases MFA-A03/A04).
2. **Exact comparison** of every bound field against the pending operation; any mismatch is a
   denial with the corresponding code (MFA-A11–A15).
3. **Expiry** checked with a monotonic clock where the platform allows; wall-clock time is a
   claim, not trusted proof (same stance as signature timestamps,
   [format.rs](../../../src/sign/format.rs) lines 46–50). Clock-drift behavior is tested
   (MFA-A07/A08).
4. **Cancellation** invalidates the nonce immediately and irreversibly (MFA-A16).
5. **Fail-closed:** any parse, state-store, clock or resource error denies the operation; there is
   no weaker fallback (SPEC §8a fail-closed rule; MFA-A18).
6. **TOTP single use across challenges:** an accepted TOTP code (its time step) is consumed once
   per factor, atomically and across all pending challenges; a second presentation in the same
   window is `replayed`, even for another challenge (RFC 6238 §5.2; MFA-A23).

### 7.4 Standardized limits and gaps

- A WebAuthn assertion over the challenge digest binds **bytes**; it does not by itself prove
  informed human approval of what the bytes mean (standard WebAuthn limit). Against a compromised
  client or a malicious relying party, displaying the operation details on a trusted surface
  ("protected display") is an additional required control in follow-up 3, with a documented
  residual risk (MFA-T03).
- A TOTP code is only a verifier-side association with a pending challenge in a time window. It
  is **not a signature over the operation**. TOTP alone must never approve high-risk operations
  or arbitrary operations (MFA-A05, policy matrix §9).
- **Offline-verifier gap (`Verified`):** local replay state needs durable anti-rollback storage,
  and no such primitive exists today (§2, guard is in-memory,
  [guard.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/guard.rs) lines 46–50). Until a follow-up provides and natively
  proves that storage, single-use guarantees hold only for a **running verifier process**, not
  across restarts or clock rollback. No offline single-use claim is made.

## 8. Capabilities, denial semantics, no-downgrade

`Proposed`.

- **Versioned capability advertisement:** verifiers advertise supported contract versions, factor
  types and assurance levels. Peers negotiate before enrollment and before each step-up where the
  mode allows.
- **Fixed denial set** (generic, input-free, like the existing API error codes
  ([API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md) lines 119–135)): `unsupported`, `insufficient_assurance`, `expired`,
  `replayed`, `revoked`, `cancelled`, `busy`, `malformed`.
- **No-downgrade:** negotiation never lowers the policy-required assurance. An unknown version,
  capability or factor type causes denial (`unsupported`), never a fallback to a weaker path
  (SPEC §8a; MFA-A19).
- **Migration/rollback rules:** no `.pqkf` or `*.key.json` format change; reserved slot types 3/4
  stay reserved for #89 key access ([slot_v2.rs](../../../src/files/slot_v2.rs) lines 1–8); any
  future format change needs its own ADR; every MFA feature can be disabled without locking users
  out of existing archives.

## 9. Policy matrix

`Proposed`; enforcement belongs to #212. Assurance levels: `L1` = valid session on an enrolled
device; `L2` = user verification on an enrolled factor; `L3` = hardware-bound user verification
(security key or device-bound passkey). L3 needs **both** `BE=0` **and** a verified attestation:
the attestation statement chains to a trusted root and the authenticator model (AAGUID) is on a
hardware allowlist. `BE=0` alone only shows a single-device credential, not hardware protection
(a software authenticator can produce it), so without verifiable attestation a credential counts
at most as L2; a credential with `BE=1` never counts as L3, whatever its current `BS`. Whether the
platforms deliver usable attestation is `Unverified/External` until follow-up 3 (MFA-A26). Two narrow levels exist only for bootstrap and recovery: `B` = a valid
one-time enrollment token presented by a not yet enrolled device (§10) and `R` = a valid offline recovery code (§10); neither satisfies
any other row.

| Operation | Required assurance | Step-up | Allowed factors | Expiry class | Modes | Enforcement |
|---|---|---|---|---|---|---|
| New device pairing | L3 | Yes | Security key / device-bound passkey | Short (minutes) | P2P, C/S | #212 (pairing flow: #214) |
| Trust changes (pin, revoke contact) | L2 | Yes | Passkey/security key | Short | P2P, C/S | #212 (trust: #105–#107) |
| Key export | L3 | Yes | Security key / device-bound passkey; TOTP excluded | Very short | P2P, C/S | #212 |
| Vault sharing | L3 | Yes | As key export | Very short | P2P, C/S | #212 |
| Recovery start / factor re-enrollment | L2, or R if no factor is left; plus consent + rate limit + cooling period | Yes | Any enrolled, or one offline recovery code; never a silent bypass | Medium | P2P, C/S | #212 (recovery: §10) |
| Factor enrollment / revocation | L2; first factor in C/S: B | Yes | Passkey/security key (TOTP only in P2P) | Short | P2P, C/S | #212 |
| Routine background synchronization | L1 | No | Session credential | Long, renewable | P2P, C/S | #212 |
| Unattended services | Narrow, non-interactive credential | No | Revocable scoped credential, expires | Bounded | C/S (and P2P daemons) | #212 |

**Unattended service credentials (`Proposed`):** narrowly scoped to a fixed operation set,
expiring, revocable, non-interactive, and **never** holding perpetual full-vault privileges; they
can never approve step-up operations. This mirrors the existing stance that the shared API token
is transport access, not user identity (§2).

## 10. Recovery

`Proposed`.

- Multiple registered factors are recommended; the policy matrix (§9) marks factor
  enrollment/revocation as step-up operations.
- **First factor in client/server mode (`B`):** the operator issues a one-time enrollment token
  out of band (bound to the user account, short-lived, single-use). A new user has no enrolled
  device and therefore no `L1` session yet, so presenting the token opens a **bootstrap session**
  bound to the presenting device that allows exactly one operation: enrolling the first factor,
  which also registers that device. Nothing else is possible in this session; once any factor
  exists the token is void and further enrollment needs `L2` (MFA-A24). P2P enrollment stays with the pairing flow
  (#214).
- **Offline recovery codes (`R`):** generated at enrollment and shown to the user once; the user
  keeps them outside any server. The verifier stores only a salted slow hash (Argon2id), never
  the code. A valid code is consumed on use and allows **only** `recovery.start`: enrolling a
  replacement factor and revoking the old ones, subject to consent, rate limit, cooling period and
  out-of-band notification. It satisfies no other operation (MFA-A20).
- Revocation and re-enrollment require explicit user consent, are rate-limited, and use a cooling
  period with an out-of-band notification as a proposed option.
- **No silent bypass:** every recovery path is an explicit, logged, auditable operation
  (secret-free audit events consumed by #212). A generic TOTP code or a session alone never
  completes recovery.
- **MFA recovery never recovers vault keys.** The "no backdoor" statement of
  [KEY_MANAGEMENT.md](../user/KEY_MANAGEMENT.md) stays true: lost authenticators can lose access
  to remote *operations*, never unlock archives.

## 11. Secrets and metadata handling

`Proposed`; failures are `Verified` gaps if violated.

- MFA/identity metadata and factor secrets are stored and transmitted separately from content
  encryption keys; nothing in the MFA stack touches `.pqkf`/`*.key.json` bytes (§8).
- No factor secrets in logs, CLI arguments, environment, audit records, or on a remote server
  (extends SPEC §3.1 "no logging of secrets" and the no-argv/env rule of SPEC §3.3).
- Factor secrets and recovery material use `SecretBytes`-style locked memory; locked-or-fail
  applies (SPEC v2.19 note; [LOCKED_SECRETS.md](LOCKED_SECRETS.md)).
- Audit events are secret-free and consumed by #212; they record operation IDs, denial codes and
  assurance levels, never challenge bytes, codes or biometric data.

## 12. Threat model

Boundaries follow [THREAT_MODEL.md](../reference/THREAT_MODEL.md): a fully compromised host
remains out of scope; a compromised *client application on an otherwise intact host* is in scope
as residual risk. All mitigations `Proposed`; residual risk stated per entry.

| ID | Threat | Mitigation (proposed) | Residual risk | Tests |
|---|---|---|---|---|
| MFA-T01 | Malicious server (C/S verifier) lies about approval or collects factor data | Server never holds factor secrets (§5.3); where a client or peer consumes an approval, it verifies the authenticator's assertion over the challenge itself against the registered public credential instead of trusting a server-signed assurance (MFA-A25) | **MFA does not protect against a malicious server for operations the server executes itself**: it holds its own signing key and can sign assurance without any factor approval. It can also deny service or replay within its own state window | MFA-A03/A04, A10, A25 |
| MFA-T02 | Phishing / relay of the challenge to another origin or device | Origin/RP binding of passkeys; challenge binds device, session, target, params digest (§7.1) | TOTP is phishable; Windows native WebAuthn origin binding unproven (§6) | MFA-A06, A12–A15 |
| MFA-T03 | Compromised client / display substitution: user approves operation B while the client requests A | Protected-display requirement on the authenticator; params digest binds exact bytes; denial on mismatch | Plain WebAuthn does not prove informed approval (§7.4); malware on host stays out of scope | MFA-A13, A15 |
| MFA-T04 | Lost phone / synced passkey spread (BE credential appears on other devices) | Prefer device-bound factors for L3 rows (§9); policy may require hardware assurance for high-risk ops | Synced passkey usable wherever its sync target is compromised | MFA-A05, A09 |
| MFA-T05 | Stolen device / stolen factor | User verification on the factor; revocation via recovery path; session binding | Offline window until revocation propagates | MFA-A05, A17 |
| MFA-T06 | Clock drift between issuer and verifier | Monotonic-clock expiry where possible; bounded skew window; denial `expired` outside window | Wall-clock dependence remains for long-lived credentials | MFA-A07, A08 |
| MFA-T07 | Rollback of verifier state (restore old snapshot to resurrect consumed nonces) | Requires durable anti-rollback store — **open gap** (§7.4); documented as unmet until a follow-up lands | Replay across restored state is possible today | MFA-A03, A18 |
| MFA-T08 | Replay / concurrent replay of a valid challenge | Atomic single-use nonce consumption; exact bound-field comparison | Cross-restart window per MFA-T07 | MFA-A03, A04 |
| MFA-T09 | Downgrade to weaker factor or contract version | Capability negotiation with no-downgrade; unknown = `unsupported` denial | none within contract | MFA-A19 |
| MFA-T10 | DoS / lockout abuse (e.g. shared-address lockout behind a reverse proxy) | Generic denials; bounded state; documented proxy caveat ([middleware.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/middleware.rs) lines 1–9) | Attacker can lock out a shared egress address | MFA-A18 |
| MFA-T11 | Malformed challenge/assurance input | Strict parsing, length limits, `malformed` denial, fail-closed | none | MFA-A18 |
| MFA-T12 | Metadata leakage via MFA records | Secret-free audit; factor metadata separated from archive metadata (§11) | Enrollment topology is visible to peers (as in #105–#107 scope) | MFA-A21 |

## 13. Positive/negative test matrix

All cases `Proposed` with stable issue-local IDs, following the acceptance-ID model of
[REKEY_DESIGN.md](REKEY_DESIGN.md) (RKEY-001…). Test levels: `mock unit`, `property`,
`bounded fuzz` (with an oracle), `race` (deterministic checkpoint, thread-scoped test hooks only,
no production fault controls — pattern of [FILE_IO_RACES.md](FILE_IO_RACES.md) section "Tests" and
[FAULT_RECOVERY.md](FAULT_RECOVERY.md)), `native` (Linux/Windows). Cases move into
[ATTACK_TEST_MATRIX.md](ATTACK_TEST_MATRIX.md) only when real can-fail evidence exists (schema 2).

| ID | Case | Expected denial/result | Level | Owner |
|---|---|---|---|---|
| MFA-A01 | Valid approval of the exact pending operation | approval, assurance recorded | mock unit | FU 2 |
| MFA-A02 | Assurance binds to challenge digest; changed byte denies | `malformed` | mock unit | FU 2 |
| MFA-A03 | Sequential replay of a consumed nonce | `replayed` | mock unit | FU 2 |
| MFA-A04 | Concurrent replay (two verifications race one nonce) | exactly one approval, other `replayed` | race | FU 2 |
| MFA-A05 | TOTP-only approval attempt of a high-risk operation | `insufficient_assurance` | mock unit | FU 4 |
| MFA-A06 | Phishing: wrong RP ID / origin / domain tag | `unsupported` | mock unit | FU 3 |
| MFA-A07 | Clock drift inside skew window | approval | mock unit | FU 2 |
| MFA-A08 | Clock drift outside skew window | `expired` | mock unit | FU 2 |
| MFA-A09 | Cross-device substitution (assurance from another enrolled device) | `malformed` | mock unit | FU 2 |
| MFA-A10 | Cross-session substitution | `malformed` | mock unit | FU 2 |
| MFA-A11 | Cross-operation substitution (approval reused for another operation) | `malformed` | mock unit | FU 2 |
| MFA-A12 | Cross-target substitution | `malformed` | mock unit | FU 2 |
| MFA-A13 | Params-digest mismatch (operation parameters differ) | `malformed` | property | FU 2 |
| MFA-A14 | Expired challenge | `expired` | mock unit | FU 2 |
| MFA-A15 | Signer/verifier identity mismatch | `malformed` | mock unit | FU 2 |
| MFA-A16 | Cancellation invalidates pending nonce | `cancelled` | mock unit | FU 2 |
| MFA-A17 | Factor revoked before/during pending challenge | `revoked` | mock unit | FU 6 |
| MFA-A18 | Fail-closed on store/clock/resource error; malformed input fuzz | `busy`/`malformed`, no approval | mock unit + bounded fuzz | FU 2 |
| MFA-A19 | Downgrade attempt (older contract version / weaker factor) | `unsupported`, no fallback | mock unit | FU 2 |
| MFA-A20 | Recovery start with one offline recovery code (`R`) within rate limit; code reuse, use for any other operation and further attempts denied | recovery start; `replayed` / `insufficient_assurance` / rate-limit denial | mock unit | FU 6 |
| MFA-A21 | Audit events contain no secrets (property over all events) | hold | property | FU 5 |
| MFA-A22 | Local archive access unaffected with MFA features disabled | hold | native (Linux+Windows) | FU 2 |
| MFA-A23 | Same valid TOTP code presented to two pending challenges in one window (also concurrently) | exactly one approval, other `replayed` | race | FU 4 |
| MFA-A24 | C/S enrollment token: first factor enrolled from a new device; any other operation in the bootstrap session, reuse, expiry or use after a factor exists | first enrollment; then `insufficient_assurance` / `replayed` / `expired` | mock unit | FU 2 |
| MFA-A26 | `BE=0` credential without verifiable hardware attestation (or AAGUID not on the allowlist) for an L3 operation | `insufficient_assurance` | mock unit | FU 3 |
| MFA-A25 | Server-signed assurance without a matching authenticator assertion, consumed by a client/peer | `malformed`, no approval | mock unit | FU 5 |

## 14. Follow-up plan

Follow-ups 2–6 from #278, as independently reviewable small PRs (model of
[SECRET_LIFETIME_REMEDIATION.md](SECRET_LIFETIME_REMEDIATION.md)). Each needs separate owner
approval under root `CLAUDE.md` (plan before code); follow-ups enabling P2P, remote or GUI
behavior additionally need a SPEC change. Follow-up 1 is this ADR.

| # | Scope | Gates | Acceptance | Proposed feature flag (default off) | Evidence needs |
|---|---|---|---|---|---|
| 2 | Transport-neutral auth-factor/assurance interface, challenge/verifier state machine, **mock** implementations only, no remote listener | #98 (contract style), owner approval | MFA-A01–A04, A07–A19, A22, A24 pass in mock tests | `mfa-core` | Linux+Windows CI; sandbox re-trace (no new sockets) |
| 3 | Passkey/FIDO2 feasibility + isolated opt-in implementation | **#89** (platform review), owner approval; SPEC change | MFA-A06, A09, A12, A26; platform matrix from §6 resolved natively | `mfa-passkey` | Native Windows (WebAuthn origin binding) and Linux (udev/HID, sandbox) evidence; dependency + licence review; security review + external review of latest commit (SPEC §5a, §8a) |
| 4 | Optional TOTP enrollment/verification + secret recovery material | owner approval; SPEC change | MFA-A05, A07, A08, A20, A23 | `mfa-totp` | Anti-bruteforce rate-limit tests; locked-memory evidence |
| 5 | Action-bound step-up integrated with #212 authorization | **#212**, owner approval; SPEC change | MFA-A01, A11–A13, A16, A21, A25 wired into policy decisions | `mfa-stepup` | #212 policy consumption tests; secret-free audit property tests |
| 6 | Offline recovery, factor revocation, device-loss negative tests | #212 (audit), owner approval; SPEC change | MFA-A17, A20 | `mfa-recovery` | Revocation propagation, rate-limit and cooling-period tests; native evidence on both platforms |

Rollback path for every follow-up: the feature is independently disableable (default-off flag),
removes no data, and never locks users out of existing archives; the optional remote modes can be
switched off without affecting local operation.

## 15. Limitations and non-claims

- **No implementation exists.** Nothing in this ADR authorizes code, ports, listeners or
  dependencies.
- **No platform evidence has been collected.** All §6 platform rows are `Unverified/External`.
- **No offline single-use guarantee exists.** Verifier replay state is process-lifetime only
  (§7.4); durable anti-rollback storage is an open prerequisite.
- **No informed-approval guarantee comes from plain WebAuthn.** An assertion proves possession of
  a bound credential over bound bytes, not that a human understood the operation (§7.4).
- The factor file (#39), the API bearer token, sender signatures and contact trust (#105–#107)
  are **not** user MFA or device trust, and are not redefined here.
- This ADR intentionally does not fix the documentation caveats of §2 (last bullet list).

## 16. References

- Issues: #278 (this), #39, #89, #98, #103 (+ #129, #137, #147–#150), #104/#210 → #214,
  #105–#107, #211, #212, #277.
- Specs and drafts: [SPEC.md](../reference/SPEC.md),
  [THREAT_MODEL.md](../reference/THREAT_MODEL.md), [V2_DRAFT.md](../reference/V2_DRAFT.md),
  [API.md](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/docs/en/user/API.md), [KEY_MANAGEMENT.md](../user/KEY_MANAGEMENT.md).
- Security precedents: [REKEY_DESIGN.md](REKEY_DESIGN.md),
  [SECRET_PROCESS_CAPABILITY_ADR.md](SECRET_PROCESS_CAPABILITY_ADR.md),
  [SECRET_LIFETIME_TESTS.md](SECRET_LIFETIME_TESTS.md),
  [SECRET_LIFETIME_REMEDIATION.md](SECRET_LIFETIME_REMEDIATION.md),
  [FILE_IO_RACES.md](FILE_IO_RACES.md), [FAULT_RECOVERY.md](FAULT_RECOVERY.md),
  [ATTACK_TEST_MATRIX.md](ATTACK_TEST_MATRIX.md), [LOCKED_SECRETS.md](LOCKED_SECRETS.md).
- Source evidence: [token.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/token.rs),
  [middleware.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/middleware.rs), [guard.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/guard.rs),
  [mod.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/api/mod.rs) (api), [serve.rs](https://github.com/SpecterAoD/pqkeep/blob/archive-full-scope-2026-12/src/cli/serve.rs),
  [factor.rs](../../../src/crypto/factor.rs), [slot_v2.rs](../../../src/files/slot_v2.rs),
  [format.rs](../../../src/sign/format.rs) (sign),
  [files_replay.rs](../../../tests/files_replay.rs), [Cargo.toml](../../../Cargo.toml),
  [deny.toml](../../../deny.toml), [ARCHITECTURE.md](../../../ARCHITECTURE.md).