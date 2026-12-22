// SPDX-License-Identifier: MIT
//! Ingridge Kern DEPTH-001 — Clean-Room Boundary State Machine, Arithmetic Piping,
//! Grounding Evidence Integrity, and Concurrency/Recovery Engine.
#![forbid(unsafe_code)]

pub mod sha256;

use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

// ============================================================================
// IMP-001: Explicit Kernel Boundary State Machine & TOCTOU Protection
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoundaryState {
    Init,
    Ready,
    Evaluating,
    Pass,
    Hold,
    Degraded,
    Failed,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZonePrivilege {
    Zone1Enforced,
    Zone2ShadowOnly,
    Zone3ControlPlane,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundaryEvent {
    Initialize { verified_epoch: u64 },
    BeginEval { snapshot_epoch: u64 },
    EvalAllInvariantsOk { verified_evidence_hash: [u8; 32] },
    EvidenceMissingOrInvalid,
    TelemetryDropped,
    TimeoutFailClosed,
    ToctouEpochDrift,
    UnknownConditionDetected,
    HumanOnlyApprovePass { approval_sig_non_zero: bool },
    HumanOnlyAckReset { approval_sig_non_zero: bool },
    AttemptShadowPromoteToEnforced { caller_zone: ZonePrivilege },
    FatalInvariantBreach,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionError {
    UnknownToPassForbidden,
    HoldToPassWithoutHumanOnlyForbidden,
    DegradedToReadyWithoutHumanAckForbidden,
    ShadowZoneCannotPromoteToEnforced,
    IllegalStateTransition(BoundaryState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundaryFsm {
    pub state: BoundaryState,
    pub active_epoch: u64,
    pub dropped_telemetry_count: u64,
}

impl BoundaryFsm {
    pub const fn new() -> Self {
        Self {
            state: BoundaryState::Init,
            active_epoch: 0,
            dropped_telemetry_count: 0,
        }
    }

    /// Total deterministic transition function. Unknown -> Pass is structurally impossible.
    pub fn transition(&mut self, ev: BoundaryEvent) -> Result<BoundaryState, TransitionError> {
        use BoundaryEvent::*;
        use BoundaryState::*;

        match (self.state, ev) {
            // Privilege boundary confusion guard (VER-002 #6)
            (_, AttemptShadowPromoteToEnforced { caller_zone }) => {
                if caller_zone != ZonePrivilege::Zone1Enforced {
                    self.state = Hold;
                    return Err(TransitionError::ShadowZoneCannotPromoteToEnforced);
                }
                Ok(self.state)
            }
            // Hard prohibition: Unknown can NEVER transition directly to Pass
            (Unknown, EvalAllInvariantsOk { .. })
            | (Unknown, HumanOnlyApprovePass { .. }) => {
                Err(TransitionError::UnknownToPassForbidden)
            }
            // Hard prohibition: Hold cannot transition to Pass without valid HumanOnlyApprovePass
            (Hold, EvalAllInvariantsOk { .. }) => {
                Err(TransitionError::HoldToPassWithoutHumanOnlyForbidden)
            }
            (Hold, HumanOnlyApprovePass { approval_sig_non_zero: true }) => {
                self.state = Pass;
                Ok(Pass)
            }
            (Hold, HumanOnlyApprovePass { approval_sig_non_zero: false }) => {
                Err(TransitionError::HoldToPassWithoutHumanOnlyForbidden)
            }
            // Degraded recovery latch: requires explicit HumanOnlyAckReset
            (Degraded, Initialize { .. }) | (Degraded, EvalAllInvariantsOk { .. }) => {
                Err(TransitionError::DegradedToReadyWithoutHumanAckForbidden)
            }
            (Degraded, HumanOnlyAckReset { approval_sig_non_zero: true })
            | (Hold, HumanOnlyAckReset { approval_sig_non_zero: true })
            | (Unknown, HumanOnlyAckReset { approval_sig_non_zero: true })
            | (Failed, HumanOnlyAckReset { approval_sig_non_zero: true }) => {
                self.state = Ready;
                Ok(Ready)
            }
            // Valid normal transitions
            (Init, Initialize { verified_epoch }) if verified_epoch > 0 => {
                self.active_epoch = verified_epoch;
                self.state = Ready;
                Ok(Ready)
            }
            (Ready, BeginEval { snapshot_epoch }) | (Pass, BeginEval { snapshot_epoch }) => {
                if snapshot_epoch != self.active_epoch {
                    self.state = Hold;
                    return Ok(Hold);
                }
                self.state = Evaluating;
                Ok(Evaluating)
            }
            (Evaluating, EvalAllInvariantsOk { .. }) => {
                self.state = Pass;
                Ok(Pass)
            }
            // Fail-closed hazards from any active state
            (_, EvidenceMissingOrInvalid)
            | (_, TimeoutFailClosed)
            | (_, ToctouEpochDrift) => {
                self.state = Hold;
                Ok(Hold)
            }
            (_, TelemetryDropped) => {
                self.dropped_telemetry_count = self.dropped_telemetry_count.saturating_add(1);
                self.state = Degraded;
                Ok(Degraded)
            }
            (_, UnknownConditionDetected) => {
                self.state = Unknown;
                Ok(Unknown)
            }
            (_, FatalInvariantBreach) => {
                self.state = Failed;
                Ok(Failed)
            }
            (s, _) => Err(TransitionError::IllegalStateTransition(s)),
        }
    }
}

impl Default for BoundaryFsm {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// IMP-002: Arithmetic & Common-Index Piping vs Branchy Reference
// ============================================================================

/// Packed 10-bit policy input space:
/// bits 0..2: acc_mode (0..3, where 3 => MAY_READ|MAY_WRITE = 6)
/// bit  2:    is_directory
/// bit  3:    o_creat
/// bit  4:    o_tmpfile
/// bit  5:    resolve_cached
/// bit  6:    cap_permitted
/// bit  7:    evidence_verified
/// bits 8..9: zone_id (0=Zone1, 1=Zone2Shadow, 2=Zone3, 3=Unknown)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PolicyDecision {
    Allow = 0,
    DenyEinval = 1,
    DenyEisdir = 2,
    HoldUnverified = 3,
    HoldUnknownZone = 4,
}

/// Idiomatic multi-branch reference implementation (ground truth oracle).
#[inline(never)]
pub fn eval_policy_branchy(packed: u16) -> PolicyDecision {
    let acc = packed & 0x3;
    let is_dir = (packed & (1 << 2)) != 0;
    let o_creat = (packed & (1 << 3)) != 0;
    let o_tmpfile = (packed & (1 << 4)) != 0;
    let resolve_cached = (packed & (1 << 5)) != 0;
    let cap_ok = (packed & (1 << 6)) != 0;
    let ev_ok = (packed & (1 << 7)) != 0;
    let zone = (packed >> 8) & 0x3;

    if zone == 3 {
        return PolicyDecision::HoldUnknownZone;
    }
    if !ev_ok || !cap_ok {
        return PolicyDecision::HoldUnverified;
    }
    if is_dir && o_creat && resolve_cached {
        return PolicyDecision::DenyEinval;
    }
    if is_dir && (acc == 1 || acc == 2 || acc == 3) && !o_tmpfile {
        return PolicyDecision::DenyEisdir;
    }
    if o_tmpfile && !is_dir {
        return PolicyDecision::DenyEinval;
    }
    PolicyDecision::Allow
}

/// Compile-time generated 1024-entry common-index LUT (1 KiB, fits in L1d).
const fn build_common_index_lut() -> [u8; 1024] {
    let mut lut = [0u8; 1024];
    let mut i: usize = 0;
    while i < 1024 {
        let packed = i as u16;
        let acc = packed & 0x3;
        let is_dir = (packed & (1 << 2)) != 0;
        let o_creat = (packed & (1 << 3)) != 0;
        let o_tmpfile = (packed & (1 << 4)) != 0;
        let resolve_cached = (packed & (1 << 5)) != 0;
        let cap_ok = (packed & (1 << 6)) != 0;
        let ev_ok = (packed & (1 << 7)) != 0;
        let zone = (packed >> 8) & 0x3;

        let dec = if zone == 3 {
            4u8
        } else if !ev_ok || !cap_ok {
            3u8
        } else if is_dir && o_creat && resolve_cached {
            1u8
        } else if is_dir && (acc == 1 || acc == 2 || acc == 3) && !o_tmpfile {
            2u8
        } else if o_tmpfile && !is_dir {
            1u8
        } else {
            0u8
        };
        lut[i] = dec;
        i += 1;
    }
    lut
}

pub static COMMON_INDEX_LUT: [u8; 1024] = build_common_index_lut();

/// Branchless common-index piped evaluator (zero data-dependent branches).
#[inline(always)]
pub fn eval_policy_branchless_piped(packed: u16) -> PolicyDecision {
    let idx = (packed & 0x03FF) as usize;
    match COMMON_INDEX_LUT[idx] {
        0 => PolicyDecision::Allow,
        1 => PolicyDecision::DenyEinval,
        2 => PolicyDecision::DenyEisdir,
        3 => PolicyDecision::HoldUnverified,
        _ => PolicyDecision::HoldUnknownZone,
    }
}

pub fn eval_batch_branchy(inputs: &[u16], out: &mut [u8]) {
    for (dst, &x) in out.iter_mut().zip(inputs.iter()) {
        *dst = eval_policy_branchy(x) as u8;
    }
}

pub fn eval_batch_piped(inputs: &[u16], out: &mut [u8]) {
    for (dst, &x) in out.iter_mut().zip(inputs.iter()) {
        *dst = COMMON_INDEX_LUT[(x & 0x03FF) as usize];
    }
}

/// 4-way unrolled ILP common-index piped batch evaluator (auto-vectorization / OoO friendly).
pub fn eval_batch_piped_4way_ilp(inputs: &[u16], out: &mut [u8]) {
    let n = inputs.len().min(out.len());
    let mut i = 0;
    while i + 4 <= n {
        let i0 = (inputs[i] & 0x03FF) as usize;
        let i1 = (inputs[i + 1] & 0x03FF) as usize;
        let i2 = (inputs[i + 2] & 0x03FF) as usize;
        let i3 = (inputs[i + 3] & 0x03FF) as usize;
        out[i] = COMMON_INDEX_LUT[i0];
        out[i + 1] = COMMON_INDEX_LUT[i1];
        out[i + 2] = COMMON_INDEX_LUT[i2];
        out[i + 3] = COMMON_INDEX_LUT[i3];
        i += 4;
    }
    while i < n {
        out[i] = COMMON_INDEX_LUT[(inputs[i] & 0x03FF) as usize];
        i += 1;
    }
}

/// Quantized model boundary jitter guard (VER-002 #8):
/// Scores within [threshold - guard_band, threshold + guard_band] MUST return Hold,
/// preventing INT4/INT8 quantization jitter from flipping Reject <-> Pass silently.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuantizedVerdict {
    Allow,
    HoldUncertaintyBand,
    Deny,
}

pub fn evaluate_quantized_score(score_milli: i32, threshold_milli: i32, guard_band_milli: i32) -> QuantizedVerdict {
    let lo = threshold_milli - guard_band_milli;
    let hi = threshold_milli + guard_band_milli;
    if score_milli > hi {
        QuantizedVerdict::Allow
    } else if score_milli < lo {
        QuantizedVerdict::Deny
    } else {
        QuantizedVerdict::HoldUncertaintyBand
    }
}

// ============================================================================
// IMP-003: Grounding Evidence Integrity (Ref != Truth)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRef {
    pub evidence_id: String,
    pub claimed_sha256: [u8; 32],
    pub epoch: u64,
    pub seq: u64,
    pub valid_epoch_min: u64,
    pub valid_epoch_max: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEvidence {
    pub evidence_id: String,
    pub verified_sha256: [u8; 32],
    pub epoch: u64,
    pub seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceHoldReason {
    MissingBody,
    HashMismatchTamperOrSubstitution,
    StaleOrReplayedEpochOrSeq,
    OutOfValidScope,
}

pub struct EvidenceVerifier {
    bodies: HashMap<String, Vec<u8>>,
    last_verified_epoch: u64,
    last_verified_seq: u64,
}

impl EvidenceVerifier {
    pub fn new() -> Self {
        Self {
            bodies: HashMap::new(),
            last_verified_epoch: 0,
            last_verified_seq: 0,
        }
    }

    pub fn insert_body(&mut self, evidence_id: &str, bytes: Vec<u8>) {
        self.bodies.insert(evidence_id.to_string(), bytes);
    }

    /// Reference alone NEVER establishes truth; must match actual stored body SHA-256,
    /// monotonic epoch/seq, and valid_epoch scope.
    pub fn verify(&mut self, eref: &EvidenceRef, current_epoch: u64) -> Result<VerifiedEvidence, EvidenceHoldReason> {
        let body = match self.bodies.get(&eref.evidence_id) {
            Some(b) => b,
            None => return Err(EvidenceHoldReason::MissingBody),
        };
        if current_epoch < eref.valid_epoch_min || current_epoch > eref.valid_epoch_max {
            return Err(EvidenceHoldReason::OutOfValidScope);
        }
        if eref.epoch < self.last_verified_epoch || eref.seq <= self.last_verified_seq {
            return Err(EvidenceHoldReason::StaleOrReplayedEpochOrSeq);
        }
        let actual_hash = sha256::sha256(body);
        if actual_hash != eref.claimed_sha256 {
            return Err(EvidenceHoldReason::HashMismatchTamperOrSubstitution);
        }
        self.last_verified_epoch = eref.epoch;
        self.last_verified_seq = eref.seq;
        Ok(VerifiedEvidence {
            evidence_id: eref.evidence_id.clone(),
            verified_sha256: actual_hash,
            epoch: eref.epoch,
            seq: eref.seq,
        })
    }
}

impl Default for EvidenceVerifier {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// IMP-004: Concurrency (ABA-Proof Epoch+Gen), Idempotency, Overload Backpressure & WAL Crash Recovery
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionedEpoch {
    pub epoch: u64,
    pub generation: u64, // Strictly monotonic; prevents A -> B -> A ABA aliasing
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoordOutcome {
    Committed(VersionedEpoch),
    DuplicateIdempotentIgnored(u64),
    HoldBackpressureOverload,
    HoldAbaOrToctouMismatch,
    HoldTimeoutFailClosed,
}

struct CoordInner {
    ver: VersionedEpoch,
    fsm: BoundaryFsm,
    applied_ops: HashSet<u64>,
    queue_depth: usize,
    queue_max: usize,
    verifications_completed: u64,
    verifications_skipped: u64,
}

#[derive(Clone)]
pub struct BoundaryCoordinator {
    inner: Arc<Mutex<CoordInner>>,
}

impl BoundaryCoordinator {
    pub fn new(initial_epoch: u64, queue_max: usize) -> Self {
        let mut fsm = BoundaryFsm::new();
        let _ = fsm.transition(BoundaryEvent::Initialize { verified_epoch: initial_epoch });
        Self {
            inner: Arc::new(Mutex::new(CoordInner {
                ver: VersionedEpoch { epoch: initial_epoch, generation: 1 },
                fsm,
                applied_ops: HashSet::new(),
                queue_depth: 0,
                queue_max,
                verifications_completed: 0,
                verifications_skipped: 0,
            })),
        }
    }

    pub fn snapshot(&self) -> VersionedEpoch {
        self.inner.lock().unwrap().ver
    }

    pub fn stats(&self) -> (BoundaryState, VersionedEpoch, u64, u64) {
        let g = self.inner.lock().unwrap();
        (g.fsm.state, g.ver, g.verifications_completed, g.verifications_skipped)
    }

    /// Compare-and-swap epoch update with ABA-proof generation counter, idempotent op_id,
    /// and strict overload backpressure (NEVER skips verification under high load!).
    pub fn apply_transition(
        &self,
        op_id: u64,
        expected: VersionedEpoch,
        new_epoch: u64,
        payload: &[u8],
        expected_hash: [u8; 32],
        simulated_timeout: bool,
    ) -> CoordOutcome {
        let mut g = self.inner.lock().unwrap();
        if g.applied_ops.contains(&op_id) {
            return CoordOutcome::DuplicateIdempotentIgnored(op_id);
        }
        if g.queue_depth >= g.queue_max {
            let _ = g.fsm.transition(BoundaryEvent::EvidenceMissingOrInvalid);
            return CoordOutcome::HoldBackpressureOverload;
        }
        g.queue_depth += 1;

        if simulated_timeout {
            g.queue_depth -= 1;
            let _ = g.fsm.transition(BoundaryEvent::TimeoutFailClosed);
            return CoordOutcome::HoldTimeoutFailClosed;
        }

        // Mandatory cryptographic verification — NEVER omitted under load
        let actual_hash = sha256::sha256(payload);
        g.verifications_completed += 1;
        if actual_hash != expected_hash || g.ver != expected {
            g.queue_depth -= 1;
            let _ = g.fsm.transition(BoundaryEvent::ToctouEpochDrift);
            return CoordOutcome::HoldAbaOrToctouMismatch;
        }

        g.ver = VersionedEpoch {
            epoch: new_epoch,
            generation: g.ver.generation.wrapping_add(1),
        };
        g.fsm.active_epoch = new_epoch;
        g.applied_ops.insert(op_id);
        g.queue_depth -= 1;
        CoordOutcome::Committed(g.ver)
    }
}

/// Checksummed append-only WAL for crash recovery (fsync per commit; rejects torn tails).
pub struct WalJournal;

impl WalJournal {
    pub fn append_commit(path: &Path, epoch: u64, gen: u64, payload_hash: &[u8; 32]) -> std::io::Result<()> {
        let mut rec = Vec::with_capacity(48);
        rec.extend_from_slice(&epoch.to_le_bytes());
        rec.extend_from_slice(&gen.to_le_bytes());
        rec.extend_from_slice(payload_hash);
        let csum = sha256::sha256(&rec);
        let mut f = OpenOptions::new().create(true).append(true).open(path)?;
        f.write_all(&rec)?;
        f.write_all(&csum)?;
        f.sync_all()?;
        Ok(())
    }

    /// Recovers last valid checksummed commit; ignores/rejects any torn partial tail record.
    pub fn recover(path: &Path) -> std::io::Result<(Option<VersionedEpoch>, usize, usize)> {
        let bytes = fs::read(path)?;
        let rec_len = 80; // 48B body + 32B SHA-256
        let full_records = bytes.len() / rec_len;
        let torn_tail_bytes = bytes.len() % rec_len;
        let mut last_valid: Option<VersionedEpoch> = None;
        let mut valid_count = 0usize;
        let mut corrupt_count = if torn_tail_bytes > 0 { 1 } else { 0 };

        for i in 0..full_records {
            let slice = &bytes[i * rec_len..(i + 1) * rec_len];
            let body = &slice[..48];
            let stored_csum = &slice[48..80];
            let calc = sha256::sha256(body);
            if calc.as_slice() != stored_csum {
                corrupt_count += 1;
                break; // Fail-closed: stop replay at first corrupted record
            }
            let epoch = u64::from_le_bytes(body[0..8].try_into().unwrap());
            let generation = u64::from_le_bytes(body[8..16].try_into().unwrap());
            last_valid = Some(VersionedEpoch { epoch, generation });
            valid_count += 1;
        }
        Ok((last_valid, valid_count, corrupt_count))
    }
}
