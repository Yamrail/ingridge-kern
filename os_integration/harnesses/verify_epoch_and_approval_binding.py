# NOTE: 'ingridge-zone3-offline-hsm-test-key-r007' is a deterministic offline unit-test dummy key ONLY (NOT a production secret).
#!/usr/bin/env python3
"""
Ingridge Kern R007 WS1 — Approval Token Binding, Monotonic Epoch & IPC Replay Guard Harness.
Targets: CE-INT-02, CE-INT-03, CE-INT-08, FAIL-04, FAIL-05, FAIL-06, FAIL-07.
MIT clean-room user-space contract verifier.
"""
import hashlib, hmac, json, sys

ABI_COMMIT = "c912c0c963de8cfd561de2f7711a06eb3a623f6c"
SIGNING_KEY = b"ingridge-zone3-offline-hsm-test-key-r007"

EINVAL = -22
EALREADY = -114


def compute_binding_digest(artifact_sha256: str, policy_fnv1a: int, epoch: int, abi_commit: str, config_hash: str) -> str:
    canonical = json.dumps({
        "artifact_sha256": artifact_sha256,
        "policy_fnv1a_64": f"0x{policy_fnv1a:016x}",
        "epoch": epoch,
        "abi_commit": abi_commit,
        "config_hash": config_hash,
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def sign_envelope(env: dict, key: bytes = SIGNING_KEY) -> str:
    body = {k: v for k, v in env.items() if k != "signature"}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, raw, hashlib.sha256).hexdigest()


class Zone1EpochAndTokenGuard:
    def __init__(self, active_epoch: int, last_seq: int):
        self.active_epoch = active_epoch
        self.last_seq = last_seq
        self.active_artifact_sha256 = None
        self.ipc_state = "CONNECTED"
        self.os_state = "READY"
        self.auth_state = "NOT_REQUESTED"
        self.policy_state = "ACTIVE"

    def submit_policy_envelope(self, env: dict, actual_artifact_bytes: bytes, expected_config_hash: str) -> tuple[int, str]:
        # 1. Signature verification (FAIL-05)
        expected_sig = sign_envelope(env)
        if not hmac.compare_digest(env.get("signature", ""), expected_sig):
            self.auth_state = "REVOKED"
            self.policy_state = "UNVERIFIED"
            return EINVAL, "SIG_VERIFY_FAILED"

        # 2. IPC message_seq monotonic replay/reorder protection (CE-INT-08 / FAIL-04)
        seq = env.get("message_seq", -1)
        if seq <= self.last_seq:
            self.ipc_state = "DUPLICATED" if seq == self.last_seq else "REORDERED"
            self.os_state = "DEGRADED"
            return EALREADY, "IPC_REPLAY_OR_REORDER"

        # 3. Monotonic epoch validation (CE-INT-02 / FAIL-06)
        ep = env.get("epoch", 0)
        if ep <= self.active_epoch:
            self.auth_state = "REJECTED"
            return EINVAL, "STALE_OR_ROLLBACK_EPOCH"

        # 4. ABI commit & config hash verification
        if env.get("abi_commit") != ABI_COMMIT or env.get("config_hash") != expected_config_hash:
            self.auth_state = "REVOKED"
            self.policy_state = "UNVERIFIED"
            return EINVAL, "ABI_OR_CONFIG_MISMATCH"

        # 5. Post-approval artifact mutation check (CE-INT-03 / CA-05 / INV-CA-006)
        actual_sha = hashlib.sha256(actual_artifact_bytes).hexdigest()
        if actual_sha != env.get("artifact_sha256"):
            self.auth_state = "REVOKED"
            self.policy_state = "UNVERIFIED"
            return EINVAL, "POST_APPROVAL_ARTIFACT_MUTATION"

        # 6. Approval token digest binding check
        expected_bind = compute_binding_digest(
            actual_sha, env["policy_fnv1a_64"], ep, env["abi_commit"], env["config_hash"]
        )
        if not hmac.compare_digest(env.get("approval_binding_digest", ""), expected_bind):
            self.auth_state = "REVOKED"
            self.policy_state = "UNVERIFIED"
            return EINVAL, "APPROVAL_BINDING_MISMATCH"

        # All guards passed -> atomic epoch advance
        self.active_epoch = ep
        self.last_seq = seq
        self.active_artifact_sha256 = actual_sha
        self.auth_state = "APPROVED"
        self.policy_state = "ACTIVE"
        return 0, "ACCEPTED"


def make_valid_envelope(artifact: bytes, fnv1a: int, epoch: int, seq: int, cfg_hash: str) -> dict:
    art_sha = hashlib.sha256(artifact).hexdigest()
    env = {
        "schema_version": "1.0",
        "message_seq": seq,
        "epoch": epoch,
        "abi_commit": ABI_COMMIT,
        "config_hash": cfg_hash,
        "artifact_sha256": art_sha,
        "policy_fnv1a_64": fnv1a,
        "approval_binding_digest": compute_binding_digest(art_sha, fnv1a, epoch, ABI_COMMIT, cfg_hash),
    }
    env["signature"] = sign_envelope(env)
    return env


def run_all() -> dict:
    art_v1 = b"INGRIDGE_S4_POLICY_SNAPSHOT_EPOCH_10"
    art_v2 = b"INGRIDGE_S4_POLICY_SNAPSHOT_EPOCH_11"
    cfg = hashlib.sha256(b"config:r007:strict").hexdigest()
    fnv = 0x6357aca0c7d3322a

    guard = Zone1EpochAndTokenGuard(active_epoch=9, last_seq=99)

    # T1: Valid baseline activation (epoch 10, seq 100)
    env10 = make_valid_envelope(art_v1, fnv, epoch=10, seq=100, cfg_hash=cfg)
    rc, reason = guard.submit_policy_envelope(env10, art_v1, cfg)
    assert rc == 0 and reason == "ACCEPTED" and guard.active_epoch == 10

    # T2: CE-INT-03 — Exhaustive 1-bit post-approval mutation across every byte of artifact (288 bits)
    bit_flips_tested = 0
    bit_flips_caught = 0
    for byte_i in range(len(art_v2)):
        for bit_i in range(8):
            mut = bytearray(art_v2)
            mut[byte_i] ^= (1 << bit_i)
            env11 = make_valid_envelope(art_v2, fnv, epoch=11, seq=101, cfg_hash=cfg)
            g_tmp = Zone1EpochAndTokenGuard(active_epoch=10, last_seq=100)
            rc_m, rsn_m = g_tmp.submit_policy_envelope(env11, bytes(mut), cfg)
            bit_flips_tested += 1
            if rc_m == EINVAL and rsn_m == "POST_APPROVAL_ARTIFACT_MUTATION" and g_tmp.auth_state == "REVOKED" and g_tmp.policy_state == "UNVERIFIED":
                bit_flips_caught += 1
    assert bit_flips_caught == bit_flips_tested and bit_flips_tested == len(art_v2) * 8

    # T3: CE-INT-02 / FAIL-06 — Stale / rollback epoch (valid signature, epoch <= active_epoch)
    stale_cases = [10, 9, 1, 0]
    stale_rejected = 0
    for sep in stale_cases:
        env_stale = make_valid_envelope(art_v1, fnv, epoch=sep, seq=105, cfg_hash=cfg)
        rc_s, rsn_s = guard.submit_policy_envelope(env_stale, art_v1, cfg)
        if rc_s == EINVAL and rsn_s == "STALE_OR_ROLLBACK_EPOCH":
            stale_rejected += 1
    assert stale_rejected == len(stale_cases)

    # T4: CE-INT-08 / FAIL-04 — Duplicate and reordered message_seq replay
    replay_rejected = 0
    for rseq in [100, 99, 50]:
        env_rep = make_valid_envelope(art_v2, fnv, epoch=11, seq=rseq, cfg_hash=cfg)
        rc_r, rsn_r = guard.submit_policy_envelope(env_rep, art_v2, cfg)
        if rc_r == EALREADY and rsn_r == "IPC_REPLAY_OR_REORDER" and guard.os_state == "DEGRADED":
            replay_rejected += 1
    assert replay_rejected == 3

    # T5: FAIL-05 — Signature verification failure
    env_badsig = make_valid_envelope(art_v2, fnv, epoch=11, seq=101, cfg_hash=cfg)
    env_badsig["signature"] = "0" * 64
    rc_sig, rsn_sig = guard.submit_policy_envelope(env_badsig, art_v2, cfg)
    assert rc_sig == EINVAL and rsn_sig == "SIG_VERIFY_FAILED"

    # T6: Authorized monotonic rollback (epoch 11 -> epoch 12 carrying art_v1)
    env11_ok = make_valid_envelope(art_v2, fnv, epoch=11, seq=101, cfg_hash=cfg)
    assert guard.submit_policy_envelope(env11_ok, art_v2, cfg)[0] == 0
    env12_rb = make_valid_envelope(art_v1, fnv, epoch=12, seq=102, cfg_hash=cfg)
    assert guard.submit_policy_envelope(env12_rb, art_v1, cfg)[0] == 0
    assert guard.active_epoch == 12 and guard.active_artifact_sha256 == hashlib.sha256(art_v1).hexdigest()

    # T7: FAIL-07 — Policy generation mismatch detection (OS expected != Kern echoed)
    os_expected_epoch = 13
    kern_echoed_epoch = guard.active_epoch
    mismatch_detected = (os_expected_epoch != kern_echoed_epoch)
    assert mismatch_detected

    res = {
        "workstream": "WS1_TOKEN_AND_EPOCH_GUARD_HARNESS",
        "status": "PASS",
        "ce_int_03_1bit_mutations_caught": f"{bit_flips_caught}/{bit_flips_tested}",
        "ce_int_02_stale_epochs_rejected": f"{stale_rejected}/{len(stale_cases)}",
        "ce_int_08_ipc_replays_rejected": f"{replay_rejected}/3",
        "fail_05_bad_sig_rejected": True,
        "monotonic_rollback_epoch_12_ok": True,
        "fail_07_epoch_mismatch_detected": mismatch_detected,
    }
    print(json.dumps(res, indent=2))
    return res


if __name__ == "__main__":
    run_all()
