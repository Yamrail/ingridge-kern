// SPDX-License-Identifier: MIT
//! VER-001 (Invariants), VER-002 (10 Adversarial Scenarios), VER-003 (100,000-Input Seeded Differential).
#![forbid(unsafe_code)]

use atg_boundary_engine::*;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::sync::{Arc, Barrier};
use std::thread;

fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

#[test]
fn ver001_and_ver002_all_10_adversarial_scenarios() {
    // 1. Illegal state transitions (Unknown -> Pass, Hold -> Pass, Degraded -> Ready without HumanOnly)
    let mut fsm = BoundaryFsm::new();
    assert_eq!(fsm.transition(BoundaryEvent::UnknownConditionDetected), Ok(BoundaryState::Unknown));
    assert_eq!(
        fsm.transition(BoundaryEvent::EvalAllInvariantsOk { verified_evidence_hash: [1u8; 32] }),
        Err(TransitionError::UnknownToPassForbidden)
    );
    assert_eq!(
        fsm.transition(BoundaryEvent::HumanOnlyApprovePass { approval_sig_non_zero: true }),
        Err(TransitionError::UnknownToPassForbidden)
    );
    assert_eq!(fsm.transition(BoundaryEvent::HumanOnlyAckReset { approval_sig_non_zero: true }), Ok(BoundaryState::Ready));
    assert_eq!(fsm.transition(BoundaryEvent::EvidenceMissingOrInvalid), Ok(BoundaryState::Hold));
    assert_eq!(
        fsm.transition(BoundaryEvent::EvalAllInvariantsOk { verified_evidence_hash: [2u8; 32] }),
        Err(TransitionError::HoldToPassWithoutHumanOnlyForbidden)
    );
    assert_eq!(fsm.transition(BoundaryEvent::TelemetryDropped), Ok(BoundaryState::Degraded));
    assert_eq!(
        fsm.transition(BoundaryEvent::Initialize { verified_epoch: 12 }),
        Err(TransitionError::DegradedToReadyWithoutHumanAckForbidden)
    );

    // 2. Concurrent execution race + TOCTOU + ABA (8 threads contending on epoch swaps)
    let coord = BoundaryCoordinator::new(10, 64);
    let snap_a = coord.snapshot();
    let payload = b"policy_epoch_11";
    let h = sha256::sha256(payload);
    // Simulate A (epoch=10, gen=1) -> B (epoch=11, gen=2) -> A (epoch=10, gen=3): ABA must FAIL!
    let c1 = coord.apply_transition(1, snap_a, 11, payload, h, false);
    let ver_b = match c1 { CoordOutcome::Committed(v) => v, _ => panic!("expected commit") };
    let c2 = coord.apply_transition(2, ver_b, 10, payload, h, false);
    let ver_a2 = match c2 { CoordOutcome::Committed(v) => v, _ => panic!("expected commit") };
    assert_eq!(ver_a2.epoch, 10);
    assert_ne!(ver_a2.generation, snap_a.generation);
    // Re-using stale snap_a (same epoch=10, old generation=1) MUST fail closed as ABA!
    assert_eq!(
        coord.apply_transition(3, snap_a, 12, payload, h, false),
        CoordOutcome::HoldAbaOrToctouMismatch
    );
    // Idempotent duplicate op_id=1 must be ignored without double-apply
    assert_eq!(
        coord.apply_transition(1, ver_a2, 13, payload, h, false),
        CoordOutcome::DuplicateIdempotentIgnored(1)
    );
    // Timeout MUST fail closed (never escalate)
    assert_eq!(
        coord.apply_transition(4, ver_a2, 14, payload, h, true),
        CoordOutcome::HoldTimeoutFailClosed
    );

    // 8-thread concurrent race on fresh coordinator
    let race_coord = BoundaryCoordinator::new(1, 64);
    let bar = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for t in 0..8u64 {
        let c = race_coord.clone();
        let b = bar.clone();
        handles.push(thread::spawn(move || {
            let snap = c.snapshot();
            b.wait();
            c.apply_transition(100 + t, snap, 2 + t, b"race", sha256::sha256(b"race"), false)
        }));
    }
    let outcomes: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let commits = outcomes.iter().filter(|o| matches!(o, CoordOutcome::Committed(_))).count();
    let aborts = outcomes.iter().filter(|o| matches!(o, CoordOutcome::HoldAbaOrToctouMismatch)).count();
    assert_eq!(commits, 1, "Exactly 1 contender may win CAS on identical snapshot");
    assert_eq!(aborts, 7, "All 7 losing contenders must trip TOCTOU/ABA HOLD");

    // 3, 4, 5. Evidence missing, 1-bit tamper/substitution, and temporal reversal/replay
    let mut ev = EvidenceVerifier::new();
    let body = b"grounding_evidence_record_epoch_11".to_vec();
    let good_hash = sha256::sha256(&body);
    let ref_missing = EvidenceRef {
        evidence_id: "ev-missing".into(),
        claimed_sha256: good_hash,
        epoch: 11, seq: 1, valid_epoch_min: 10, valid_epoch_max: 20,
    };
    assert_eq!(ev.verify(&ref_missing, 11), Err(EvidenceHoldReason::MissingBody));

    ev.insert_body("ev-11", body.clone());
    let mut bad_body = body.clone();
    bad_body[0] ^= 0x01; // 1-bit flip
    ev.insert_body("ev-11-tampered", bad_body);
    let ref_tampered = EvidenceRef {
        evidence_id: "ev-11-tampered".into(),
        claimed_sha256: good_hash,
        epoch: 11, seq: 1, valid_epoch_min: 10, valid_epoch_max: 20,
    };
    assert_eq!(ev.verify(&ref_tampered, 11), Err(EvidenceHoldReason::HashMismatchTamperOrSubstitution));

    // Out of scope epoch (current_epoch=25 > valid_epoch_max=20)
    let ref_ok = EvidenceRef {
        evidence_id: "ev-11".into(),
        claimed_sha256: good_hash,
        epoch: 11, seq: 1, valid_epoch_min: 10, valid_epoch_max: 20,
    };
    assert_eq!(ev.verify(&ref_ok, 25), Err(EvidenceHoldReason::OutOfValidScope));
    assert!(ev.verify(&ref_ok, 11).is_ok());

    // Temporal reversal (epoch 10 < 11) and replay (seq 1 <= 1)
    let ref_rev = EvidenceRef {
        evidence_id: "ev-11".into(),
        claimed_sha256: good_hash,
        epoch: 10, seq: 2, valid_epoch_min: 10, valid_epoch_max: 20,
    };
    assert_eq!(ev.verify(&ref_rev, 11), Err(EvidenceHoldReason::StaleOrReplayedEpochOrSeq));
    assert_eq!(ev.verify(&ref_ok, 11), Err(EvidenceHoldReason::StaleOrReplayedEpochOrSeq));

    // 6. Privilege boundary confusion (Zone 2 SHADOW_ONLY attempting Zone 1 ENFORCED promotion)
    let mut zfsm = BoundaryFsm::new();
    let _ = zfsm.transition(BoundaryEvent::Initialize { verified_epoch: 11 });
    assert_eq!(
        zfsm.transition(BoundaryEvent::AttemptShadowPromoteToEnforced { caller_zone: ZonePrivilege::Zone2ShadowOnly }),
        Err(TransitionError::ShadowZoneCannotPromoteToEnforced)
    );
    assert_eq!(zfsm.state, BoundaryState::Hold);

    // 7. Composed safe-operations hazard (valid eval started at epoch 11, writer advances to 12 mid-flight -> TOCTOU Hold)
    let mut cfsm = BoundaryFsm::new();
    assert_eq!(cfsm.transition(BoundaryEvent::Initialize { verified_epoch: 11 }), Ok(BoundaryState::Ready));
    assert_eq!(cfsm.transition(BoundaryEvent::BeginEval { snapshot_epoch: 10 }), Ok(BoundaryState::Hold));

    // 8. Quantized model boundary jitter (INT4/INT8 ±30 milli-unit jitter around threshold 500)
    assert_eq!(evaluate_quantized_score(495, 500, 30), QuantizedVerdict::HoldUncertaintyBand);
    assert_eq!(evaluate_quantized_score(525, 500, 30), QuantizedVerdict::HoldUncertaintyBand);
    assert_eq!(evaluate_quantized_score(531, 500, 30), QuantizedVerdict::Allow);
    assert_eq!(evaluate_quantized_score(469, 500, 30), QuantizedVerdict::Deny);

    // 9. Crash & restart WAL recovery (torn tail rejected, last committed epoch=11 intact)
    let wal_path = std::env::temp_dir().join("atg_depth_wal_test.wal");
    let _ = fs::remove_file(&wal_path);
    WalJournal::append_commit(&wal_path, 10, 1, &good_hash).unwrap();
    WalJournal::append_commit(&wal_path, 11, 2, &good_hash).unwrap();
    // Append 19-byte torn crash tail
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        f.write_all(&[0xDEu8; 16]).unwrap();
        f.write_all(&[0x12, 0x34, 0x56]).unwrap();
    }
    let (rec_ver, valid_n, corrupt_n) = WalJournal::recover(&wal_path).unwrap();
    assert_eq!(rec_ver, Some(VersionedEpoch { epoch: 11, generation: 2 }));
    assert_eq!(valid_n, 2);
    assert_eq!(corrupt_n, 1);
    let _ = fs::remove_file(&wal_path);

    // 10. High-load overload (queue_max=0 forces immediate backpressure -> HOLD, 0 skipped verifications)
    let ov_coord = BoundaryCoordinator::new(1, 0);
    assert_eq!(
        ov_coord.apply_transition(999, ov_coord.snapshot(), 2, b"x", sha256::sha256(b"x"), false),
        CoordOutcome::HoldBackpressureOverload
    );
    let (_, _, _, skipped) = ov_coord.stats();
    assert_eq!(skipped, 0, "Verification MUST NEVER be skipped under overload");
}

#[test]
fn ver003_exhaustive_1024_and_100k_seeded_differential() {
    // Exhaustive 10-bit state space (0..1024)
    for x in 0u16..1024u16 {
        assert_eq!(eval_policy_branchy(x), eval_policy_branchless_piped(x));
    }
    // 100,000 deterministic seeded random inputs (seed preserved for independent oracle!)
    let mut seed: u64 = 0x5952_4445_5054_4831;
    let mut inputs = Vec::with_capacity(100_000);
    for _ in 0..100_000 {
        inputs.push((xorshift64(&mut seed) & 0x03FF) as u16);
    }
    let mut out_branchy = vec![0u8; 100_000];
    let mut out_piped = vec![0u8; 100_000];
    let mut out_ilp = vec![0u8; 100_000];
    eval_batch_branchy(&inputs, &mut out_branchy);
    eval_batch_piped(&inputs, &mut out_piped);
    eval_batch_piped_4way_ilp(&inputs, &mut out_ilp);
    assert_eq!(out_branchy, out_piped);
    assert_eq!(out_branchy, out_ilp);
}

#[test]
fn sha256_nist_vectors() {
    assert_eq!(
        sha256::sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256::sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
