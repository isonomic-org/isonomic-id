// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Regression tests for the key-log findings in `docs/architecture.md`.
//!
//! Each test states the rule the review asks for and fails today, so it is
//! ignored until the rule lands. Run them with:
//!
//! cargo test -p id-core --test log_findings -- --ignored

use id_core::log::{Commitment, Kind, Log, Op};
use id_core::{KeyAlg, Signer};
use id_keys::{KeyStore, MemoryKeyStore, StoredKey};
use std::sync::Arc;

struct Keys(Arc<dyn KeyStore>);

impl Keys {
    fn new() -> Self {
        Keys(Arc::new(MemoryKeyStore::new()))
    }
    fn make(&self, label: &str) -> StoredKey {
        StoredKey::generate(self.0.clone(), KeyAlg::P256, label).expect("key")
    }
}

fn dev(key: &StoredKey) -> Commitment {
    Commitment::device(&key.public_key())
}

fn kit(key: &StoredKey) -> Commitment {
    Commitment::recovery(&key.public_key())
}

fn add(key: &StoredKey) -> Op {
    Op::add(key.public_key())
}

/// A person with one device `d1`, its rotation key `r1` and a kit key `k1`.
fn person(keys: &Keys) -> (Log, StoredKey, StoredKey, StoredKey) {
    let (d1, r1, k1) = (keys.make("d1"), keys.make("r1"), keys.make("k1"));
    let next = vec![dev(&r1), kit(&k1)];
    let log = Log::create(Kind::Person, None, vec![add(&d1)], next, 100, &d1).expect("create");
    (log, d1, r1, k1)
}

#[test]
#[ignore = "finding M2: fails until used rotation fingerprints are tracked"]
fn a_rotation_key_that_signed_an_entry_never_signs_a_later_one() {
    let keys = Keys::new();
    let (mut log, _d1, r1, k1) = person(&keys);
    let (r1b, r1c) = (keys.make("r1b"), keys.make("r1c"));

    let next = vec![dev(&r1b), kit(&k1)];
    log.append(vec![], next, 110, &r1, &[]).expect("first use");

    // The next entry commits to the spent key again, and it signs once more.
    let again = vec![dev(&r1), kit(&k1)];
    let recommitted = log.append(vec![], again, 120, &r1b, &[]).is_ok();
    let next = vec![dev(&r1c), kit(&k1)];
    let signed_twice = recommitted && log.append(vec![], next, 130, &r1, &[]).is_ok();
    assert!(!signed_twice, "r1 signed entries 1 and 3");
}

#[test]
#[ignore = "finding M3: fails until signing and rotation keys must differ"]
fn a_current_signing_key_cannot_be_committed_as_a_rotation_key() {
    let keys = Keys::new();
    let (mut log, d1, r1, k1) = person(&keys);
    let r1b = keys.make("r1b");

    // The entry commits to the fingerprint of the device's signing key,
    // which then changes the log.
    let mixed = vec![dev(&d1), kit(&k1)];
    let committed = log.append(vec![], mixed, 110, &r1, &[]).is_ok();
    let next = vec![dev(&r1b), kit(&k1)];
    let signed_the_log = committed && log.append(vec![], next, 120, &d1, &[]).is_ok();
    assert!(!signed_the_log, "signing key d1 signed a log entry");
}

#[test]
#[ignore = "finding M4: fails until `ctl` is checked against the log's kind"]
fn a_person_log_cannot_carry_or_gain_a_controller() {
    let keys = Keys::new();
    let (owner, ..) = person(&keys);

    let (d1, r1) = (keys.make("p-d1"), keys.make("p-r1"));
    let ctl = Some(owner.id().clone());
    let made = Log::create(Kind::Person, ctl, vec![add(&d1)], vec![dev(&r1)], 100, &d1);
    let carried = made.is_ok();

    // A device rotation key gives an existing person a controller.
    let keys = Keys::new();
    let (mut log, _d1, r1, k1) = person(&keys);
    let next = vec![dev(&keys.make("r1b")), kit(&k1)];
    let ops = vec![Op::SetController(owner.id().clone())];
    let gained = log.append(ops, next, 110, &r1, &[]).is_ok();

    assert_eq!(
        (carried, gained),
        (false, false),
        "a person log (carried, gained) a controller"
    );
}

#[test]
#[ignore = "finding M4: fails until the owner signs `ctl` (version 2)"]
fn an_agent_cannot_name_an_owner_who_signed_nothing() {
    let keys = Keys::new();
    let (owner, ..) = person(&keys);

    // The owner's keys are never used: the agent alone claims the owner.
    let (a1, ar1) = (keys.make("a1"), keys.make("ar1"));
    let ctl = Some(owner.id().clone());
    let made = Log::create(Kind::Agent, ctl, vec![add(&a1)], vec![dev(&ar1)], 100, &a1);
    assert!(
        made.is_err(),
        "an agent named an owner without its signature"
    );
}

#[test]
#[ignore = "finding L1: fails until `at` has an upper bound"]
fn an_entry_dated_at_the_end_of_time_is_refused() {
    let keys = Keys::new();
    let (mut log, _d1, r1, k1) = person(&keys);

    let next = vec![dev(&keys.make("r1b")), kit(&k1)];
    let tried = log.append(vec![], next, u64::MAX, &r1, &[]);
    assert!(tried.is_err(), "an entry dated u64::MAX was accepted");
}
