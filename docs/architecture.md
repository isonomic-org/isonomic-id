# Architecture review

Reviewed 5 Dec 2026 at `fbdf77b`, against `docs/spec.md` (version 1, frozen),
`docs/status.md` and the code. Scope: identity, key log, recovery keyphrase,
grants, the check function, key stores and the Ethereum binding. Findings
marked *confirmed* (M2, M3, M4, L1) each have a regression test in
`crates/id-core/tests/log_findings.rs`, ignored until its rule lands. H1 was
*checked by hand* and has no test here: its fix and test are handled
privately.
Nothing here changes a frozen format; items that would are marked
`needs-master`.

## 1. Current architecture

### Components

| Crate | Role | Depends on |
| --- | --- | --- |
| `id-core` | IDs, keys, framing, CBOR codec, envelope, key log, `Directory`, `KeyResolver` | ring, ciborium, serde |
| `id-keys` | `KeyStore`, `StoredKey`, `MemoryKeyStore`, `MacKeyStore` | id-core, ring; Mac: security-framework, p256 |
| `id-eth` | Ethereum key from a seed, address, personal-message signing, `EthBinding`, `create2` | id-core, k256, sha3, ring |
| `id-resource` | Resource IDs, records, parent and provenance walks, selectors | id-core |
| `id-grants` | Grant format, narrowing, `verify_chain`, `Revocations` | id-core, id-resource, ring, serde |
| `id-check` | `check`, `World`, `ChainCache`, `VersionedWorld` | id-core, id-grants, id-resource |
| `id-testkit` | Fake principals, world, clock | all of the above except id-eth |

The library opens no socket and reads no clock. It takes randomness from
the OS, and only `MacKeyStore` stores anything. The host supplies time, the
`World` (key resolution, revocations, resources, spend, membership), storage
for logs, and caller authentication: `check` trusts `Request::principal`.

### Data flow

1. **Create.** The device makes a signing key `d` and a rotation key `r` in
   its `KeyStore`. Someone also makes the recovery key `k`; the code does not
   say where. `Log::create` signs entry 0 with `d`, adding `d` and committing
   to `fp(r)` (device) and `fp(k)` (recovery). ID = `did:iso:` +
   `SHA-256("isonomic-id/v1/log\0" ‖ payload)`.
2. **Change.** `Log::append` signs the next entry with a committed rotation
   key, which must not be committed to again. The caller destroys it.
3. **Bind.** `EthKey::from_seed` derives the Ethereum key (HKDF-SHA256, salt
   `isonomic-id/v1`, info `eth‖counter`). Its signature over
   `Isonomic ID binding v1\n<id>` goes in a `bind` op, checked by `EthBinding`.
4. **Verify.** A verifier calls `Directory::accept(entries)`. It replays the
   whole log, compares entry digests with what it knew, and accepts a
   continuation, ignores an older copy or reports a `Fork`.
5. **Grant.** A signing key signs a `Grant`. Each later link names its parent
   and only narrows it.
6. **Check.** `check(request, world)`: resource exists → owner allowed →
   `verify_chain` (signatures, `is_current_key`, narrowing, dates,
   revocation) → owner, holder, action, scope, budget → derived-data
   sources → ask or allow. `ChainCache` memoises `verify_chain` by the digest
   of the chain's bytes, keyed to `VersionedWorld::version`.

### Keys and where they live

| Key | Scheme | Lives in | Power |
| --- | --- | --- | --- |
| Device signing key | P-256 (chip) or Ed25519 | `KeyStore` | Signs grants and data |
| Device rotation key | either | `KeyStore` | Signs one log entry; meant not to change recovery commitments (but H1) |
| Recovery rotation key | either | **undefined**, issue 14 | Signs one log entry; may change everything |
| Ethereum key | secp256k1 | **plain process memory** (`EthKey`) | Signs the binding |
| Agent and app keys | Ed25519 | `KeyStore` | Sign grants |

### Recovery and the keyphrase today

There is no keyphrase, recovery seed or kit type. Recovery works in tests
because the test holds `k1` in a `MemoryKeyStore` and signs with it. Its
security rests on log rules 3 and 4 (no re-commit, recovery commitments
changed only by a recovery key) and on forks never being resolved
automatically. Rule 4 can be bypassed today (H1). The only seed-based
derivation is the Ethereum key's, and no test asserts its output.

## 2. Threat model

| Adversary | Can | Cannot | Mitigation today |
| --- | --- | --- | --- |
| Stolen unlocked device | Sign grants until evicted; use its unused rotation key to append (remove other keys, add its own, bind its own Ethereum account); **lock the kit out (H1)** | Change the set of recovery fingerprints | Kit evicts it, unless H1 came first; then only a fork |
| Stolen device, old used rotation key | Nothing, unless that key was committed again (M2) | Extend the log | Rule 3, immediate re-commit only |
| Stolen kit | Everything: append, rotate the kit, show a fork | Rewrite history for a verifier that saw the real log | Fork refused and shown to a person |
| Forger facing a newcomer | Present a branch from an unused rotation key | Fool a verifier that holds the head | None until `State::head` is anchored |
| Lost device and lost kit | Nothing; the identity is frozen | | None (by design) |
| Malicious log or grant bytes | Waste CPU and memory | Crash a decoder (fuzzed) | Size and depth limits, entry count (M8) |
| Careless host | Use a stale cache after revocation; overspend a budget | | Documented duty to bump `version` (M6, M7) |
| Spoofed agent | Claim any owner in `ctl` | Get a grant without the owner signing it | Grants check signatures, not `ctl` (M4) |
| Caller claiming a principal | Use a leaked chain, or claim to be the owner | Pass `check` when the host authenticates callers | Host's job; not stated in the spec |

## 3. Crypto choices

Sound overall: audited libraries only, a domain on every signature and
digest, signatures over bytes as received (so P-256 and CBOR malleability
cannot change an ID, because IDs hash the payload, not the signature), and
fingerprint commitments that keep the next rotation key hidden until it is
used. Notes:

- Two stacks, ring and RustCrypto (k256 and sha3; p256 on Mac). Each is
  justified: ring has no secp256k1, and p256 only parses DER on Mac. Keep it
  that way; do not add a third.
- HKDF from a 256-bit seed is right for derivation. A phrase needs no
  stretching as long as it carries 256 bits of entropy. An optional
  passphrase would need a memory-hard KDF, which is a new dependency.
- P-256 and Ed25519 fit the hardware they serve. Recovery keys derived from
  a phrase must be software keys; Ed25519 is the natural choice, and the
  vectors already use Ed25519 recovery keys.
- `id_eth::recover` accepts `v` in 0–3 and 27–30. That is harmless, because
  the address must match.

## 4. Findings, ranked

**High**

- **H1. A stolen device rotation key can lock the kit out** (*checked by
  hand*). `step` takes the *first* commitment whose fingerprint matches the signer,
  and rule 4 compares only the set of recovery fingerprints. A thief holding
  `r1` appends `next = [fp(k1) as device, fp(k1) as recovery, fp(t) as
  device]`. The recovery set is unchanged, so the entry is accepted. From
  then on `k1` signs as a *device* key: rotating the kit fails with
  `RecoveryChanged`, and keeping it fails with `Reused`. The thief keeps
  `t` and can go on appending. The kit's only move is a competing branch from
  before the thief's entry, which the directory reports as a fork for a
  person to decide. This defeats decision 3 in `status.md`. `signer_role`
  has the same first-match order. Fix: refuse duplicate fingerprints in
  `next` (v1 vectors still pass). It is a rule change, so `needs-master`;
  treat it as a security fix.
- **H2. The recovery kit does not exist (issue 14).** Nothing derives,
  encodes, stores or restores a recovery key, or says where `k` is made. An
  integrator following the tests will put `k` in a device `KeyStore`, where
  it is lost or stolen with the device. No test asserts `EthKey::from_seed`
  against a fixed answer either (`person.eth` comes from `[9; 32]` but is
  never derived again), so a refactor could silently change what a kit
  restores.

**Medium**

- **M1. A person can be created with no recovery commitment.**
  `Log::create` accepts `next` with no recovery role, or empty. Such an
  identity can never be recovered. Fix it in the API: a `Log::create_person`
  that requires a kit commitment.
- **M2. A rotation key is "used once" only against the entry it signs**
  (*confirmed*). `r1` signs entry 1, entry 2 commits to `r1` again, and `r1`
  signs entry 3. Refusing that means tracking used fingerprints in `State`:
  `needs-master`.
- **M3. Signing and rotation keys can mix** (*confirmed*). An entry may
  commit to a current signing key's fingerprint, and that key then signs
  the log. The spec says the two "never mix". Rule change: `needs-master`.
- **M4. `controller` is unauthenticated and unchecked against kind**
  (*confirmed*). Any agent may name any owner at genesis. Any log, a
  person's included, may carry or change `ctl`, and a device rotation key
  may change it. `check` does not read it, but adopters are expected to
  (status, harness request). Require an owner countersignature (v2) or
  document it as a claim.
- **M5. The Ethereum key sits outside every `KeyStore`.** `EthKey` keeps its
  secret in process memory, and the seed buffers in `generate` and
  `from_seed` are not zeroised. That breaks "private keys never leave a
  store". Put it behind a store or an `EthSigner` trait and zeroise the
  buffers (`zeroize` is already allowed).
- **M6. Budgets are checked, not enforced.** `check` reads `spent`, with no
  reservation, so two concurrent uses can both pass. A request with no
  `cost`, or a cost in another unit, skips every budget, and a v1 vector
  depends on that. A `reserve`/`commit` hook on `World` is additive. Denying
  a budgeted chain without a cost needs v2 and `needs-master`.
- **M7. Cache hits skip revocation and current-key checks.** A revocation or
  key removal that the host forgets to signal through `version` stays
  allowed from the cache. Both are cheap lookups; run them on every hit.
- **M8. Log size is bounded only per entry.** 4096 entries × 64 KiB can
  reach 256 MiB, and every `accept` replays all of it. Give the host a
  configurable total cap outside the v1 rules, plus incremental accept (O1).
- **M9. Newcomers can be shown a forged branch** (known, in the spec).
  Nothing anchors `State::head`, and no API lets a host pin a head it
  learned out of band.
- **M10. `MacKeyStore` shares one namespace.** Every program using this
  crate sees, uses and deletes the same `isonomic-id:` keys, device rotation
  keys included. Software keys (Ed25519, and P-256 when the chip is
  unavailable, as on every test build) sit in the login keychain with
  default accessibility, so they can move with a backup.

**Low**

- **L1.** `entry.at` has no upper bound; `u64::MAX` is accepted (*confirmed*)
  and forces every later entry to the same value.
- **L2.** `KeyResolver::is_current_key` takes `at`, which `Directory`
  ignores.
- **L3.** `Log::append` borrows the rotation key and leaves destroying it to
  the caller, which invites M2. Take a `StoredKey` and destroy it on
  success.
- **L4.** `Log::append` never checks `MAX_ENTRIES`. A 4097th entry is
  accepted locally, then every verifier refuses the whole log.
- **L5.** The vectors and the check tests make agents with `next: []`, which
  can never rotate or move. The API supports an owner-held rotation key, so
  give it a helper.
- **L6.** A binding proof signs only the ID, so a rotation-key holder can
  re-bind an address the owner unbound.
- **L7.** `MemoryKeyStore::insert_ed25519_seed` is public in a shipped crate;
  put it behind a `test-keys` feature. `MacKeyStore::new` makes and deletes a
  chip key, and each `sign` searches the keychain.
- **L8.** The published timings come from `spikes/root`, not the library.
  `ChainCache` clears every entry when full. Cargo warns that
  `workspace.package.license` is unused.

## 5. Gaps against the spec and status

| Claim | Reality |
| --- | --- |
| A stolen device "cannot lock the kit out" (status, decision 3) | It can (H1) |
| Signing and rotation keys "never mix" | Not enforced (M3) |
| Rotation keys are "used once"; the gate refuses used keys | Only the key that just signed (M2) |
| Agents and apps have logs "naming their owner" | Named, not proved (M4) |
| Private keys never leave a store | Except the Ethereum key (M5) |
| The kit restores the Ethereum key | Derivation exists; kit, phrase and pinned output do not (H2) |
| Timings for the library | Measured on the prototype (L8) |

Everything else in `spec.md` matches the code: ID length, framing, CBOR
limits, grant rules 1–6, check order and cache rules.

## 6. Optimisations

| # | Change | Expected effect |
| --- | --- | --- |
| O1 | `Directory::accept` compares prefix digests, then verifies only the new suffix from the stored `State` | Signature work falls from all n entries to the k new ones (~50–70 µs each, by the prototype's figures); decoding and hashing stay linear |
| O2 | Serialise and restore `Directory` states | No full replay of every log at start-up |
| O3 | `SignedGrant` keeps the digest of its received bytes; the cache key reuses it | Drops a CBOR re-encode per link per check |
| O4 | Two-generation or LRU eviction in `ChainCache` | No cold-cache cliff at 4096 |
| O5 | `MacKeyStore` caches the chip probe and `SecKey` references | Removes a keychain search per signature |
| O6 | Revocation and current-key checks on cache hits (M7) | Two lookups; removes a correctness hazard |
| O7 | `cargo run --release -p id-bench`, built on the library crates | Timings that track the shipped code |

## 7. Target architecture

### Recovery kit (`id-recovery`, new crate)

```
phrase (24 words, 256-bit entropy, checksum, version word)
  └─ seed = entropy
       ├─ HKDF(seed, "isonomic-id/v1", "recovery" ‖ u32 i) → Ed25519 recovery key k_i
       └─ HKDF(seed, "isonomic-id/v1", "eth" ‖ counter)    → Ethereum key (unchanged)
```

- **No state on the kit.** To recover, derive `k_0…k_N` and pick the one whose
  fingerprint the head commits to as recovery. Sign with `k_i` and commit to
  `k_{i+1}`. A paper phrase is the whole kit.
- **Never stored on a device.** `RecoveryKit` implements `Signer`, holds the
  seed in a zeroising buffer, and exists only during setup and recovery.
  Setup shows the phrase once, asks for it back, and commits to `k_0`.
- **Encoding.** Use the standard 2048-word English list and checksum, so
  existing paper and steel backups work. Do not derive with the standard
  wallet path: typing the phrase into a wallet would then expose the
  recovery keys. Say so in the user-facing text.
- **Optional passphrase** only with a memory-hard KDF, which needs a reviewed
  dependency line.
- **Vectors.** Add `vectors/kit/`: phrase → seed → `k_0`, `k_1` fingerprints
  → Ethereum address.
- **Depends on H1.** A kit is worth nothing while a device can disable it.

### Identity API

- `Log::create_person(device, rotation, kit_commitment, …)` requires a
  recovery commitment (M1). `Log::create_agent(owner_rotation, …)` commits
  to a rotation key the owner holds (L5).
- `Log::append` takes the rotation `StoredKey` by value, destroys it on
  success (L3), and refuses entry 4097 (L4).
- `Directory`: incremental accept (O1), a host-set total byte cap (M8),
  `pin_head(id, digest)` for heads learned out of band (M9), and
  serialisable state (O2).

### Authority

- `World::reserve(grant, cost)` with `commit` and `release`, so budgets are
  enforced, not just checked (M6).
- Cache hits re-check revocation and keys (M7). Approval becomes a one-use
  grant when the agent host adopts the crate, as already planned.
- Version 2 (`needs-master`, `vectors/v2/`): no duplicate fingerprints in
  `next` (H1, sooner if possible), full single use (M2), disjoint key roles
  (M3), owner-signed `ctl` and kind checks (M4), budgets require a cost
  (M6), and an `at` skew bound (L1).

### Keys

- The Ethereum key goes behind a store (M5). `MacKeyStore` gets an app
  namespace for its labels and `ThisDeviceOnly` accessibility (M10).

## 8. Features: state and next step

| Feature | State | Next |
| --- | --- | --- |
| Key-log identity | Done, frozen | H1, O1, O2, M1 helper |
| Device add, remove, replace | Done | L3, L4 |
| Recovery keyphrase and kit | Missing | H2, `id-recovery` |
| Ethereum binding | Done | M5, pin derivation |
| Smart-account address | Arithmetic only | Waits for the factory decision |
| Grants and check | Done, frozen | M6, M7 |
| Owner-verified agent transfer | Missing | M4 (v2) |
| Head anchoring | Digest only | M9 `pin_head` now, chain later |
| Signed data checkpoints | Missing | Issue 15 |

## 9. Testability and QA plan

Strong today: 40 hermetic library tests (plus one in the spike, and five
ignored regression tests for M2, M3, M4 and L1), frozen v1
vectors, four fuzz targets, a cache-equals-plain property, a test that
enforces the dependency allow-list, and `--locked` CI. Gaps and the plan:

1. **Log rules past the signature check.** Add a `key_log_logic` fuzz target
   that signs mutated entries again with test keys, as `grant_logic` does.
   It asserts that only a recovery key can stop the kit from signing (fails
   until H1), and that no fingerprint signs twice (fails until M2).
2. **Recovery scenarios** as integration tests: lost device; stolen device
   racing the kit; stolen kit shown as a fork; kit used twice in a row; both
   lost. The H1 scenario's test comes with its fix.
3. **Kit.** Round-trip phrase encoding; a bad checksum, wrong word and wrong
   version refused; the phrase parser fuzzed; derivation vectors.
4. **Host misuse.** The cache after a revocation or key removal with no
   version bump (M7); concurrent budget use (M6); a spoofed controller (M4).
5. **Limits.** A 4096-entry log, entry 4097, and a maximum-size entry, timed
   (M8, L4).
6. **Mac.** Keep the one manual command; add a test with two stores in
   different namespaces (M10).
7. **Benchmarks** from the library (O7), checked against the targets in
   `status.md`.

## 10. References

- `docs/spec.md`, `docs/status.md`, `vectors/v1/vectors.txt`,
  `fuzz/README.md`.
- RFC 5869 (HKDF), RFC 8032 (Ed25519), FIPS 186-5 (ECDSA P-256), RFC 8949
  (CBOR), EIP-191 (personal messages), EIP-1014 (`create2`), BIP-39 (word
  list and checksum only).
- Internal: "Decision: the root of an Isonomic identity"; "Isonomic Identity
  and Authority: architecture v0.1"; issues 14 and 15; isonomic-capsule R7.

## 11. Proposed issues, in priority order

None are filed. Each is one branch and one pull request.

| P | Title | Findings | Label |
| --- | --- | --- | --- |
| P0 | Refuse duplicate fingerprints in `next`; role lookup prefers recovery | H1 | `needs-master`, security |
| P0 | Recovery kit: phrase, derivation, `RecoveryKit` signer, vectors | H2 | extends issue 14 |
| P1 | Require a recovery commitment when creating a person | M1 | |
| P1 | Re-check revocation and keys on cache hits | M7, O6 | |
| P1 | Move the Ethereum key behind a store; zeroise seeds | M5 | |
| P1 | Budget reservation hook in `World` | M6 | |
| P1 | `MacKeyStore`: app namespace, accessibility, cached refs | M10, O5, L7 | |
| P1 | Incremental `Directory::accept` and a host-set size cap | O1, M8 | |
| P2 | `Directory::pin_head` and serialisable state | M9, O2 | |
| P2 | `Log::append` destroys the rotation key and stops at 4096 | L3, L4 | |
| P2 | `key_log_logic` fuzz target and recovery scenario tests | QA 1–2 | |
| P2 | Version 2 rules: single use, disjoint roles, owner-signed `ctl`, budgets need a cost, `at` bound | M2, M3, M4, M6, L1 | `needs-master` |
| P3 | Owner-held rotation key helper for agents | L5 | |
| P3 | `id-bench` from library crates | L8, O7 | |
| P3 | Feature-gate seeded test keys; workspace licence field; cache eviction | L7, L8, O4 | |
