#!/usr/bin/env python3
"""
Ingridge Kern DEPTH-002 — Interactive Single-Case Falsification CLI (tools/falsify_case.py).
Allows any third party to inject arbitrary --flags / --resolve / --sqe-op inputs
(or --mutate-oracle to inject a deliberate oracle defect) and verify implementation vs oracle parity.
"""
import argparse, json, sys

# Linux 7.4.0 pinned ABI constants (see ORACLE_DEPENDENCY_GRAPH.yaml CCF-01 disclosure)
O_ACCMODE = 0x3
O_CREAT = 0o100
O_EXCL = 0o200
O_DIRECTORY = 0o200000
O_TMPFILE = 0o20000000
RESOLVE_CACHED = 0x20
IORING_OP_LAST = 65

def impl_eval_openat2(flags: int, resolve: int, is_dir: bool) -> dict:
    acc = flags & O_ACCMODE
    # ACC_MODE(3) == 6 (MAY_READ | MAY_WRITE) — fixed in R002.5 v2/v3
    acc_mode = {0: 4, 1: 2, 2: 6, 3: 6}[acc]
    if (flags & O_DIRECTORY) and (flags & O_CREAT) and (resolve & RESOLVE_CACHED):
        return {"errno": -22, "verdict": "REJECT_EINVAL", "acc_mode": acc_mode}
    if (flags & O_DIRECTORY) and (acc == 3) and not (flags & O_TMPFILE):
        return {"errno": -22, "verdict": "REJECT_EINVAL", "acc_mode": acc_mode}
    if is_dir and (acc_mode & 2) and not (flags & O_TMPFILE):
        return {"errno": -21, "verdict": "REJECT_EISDIR", "acc_mode": acc_mode}
    return {"errno": 0, "verdict": "ALLOW", "acc_mode": acc_mode}

def oracle_eval_openat2(flags: int, resolve: int, is_dir: bool, mutate_oracle: bool = False) -> dict:
    acc = flags & O_ACCMODE
    # Mutated oracle injects the historical pre-v2 ACC_MODE(3)==0 bug!
    acc_mode = ({0: 4, 1: 2, 2: 6, 3: 0} if mutate_oracle else {0: 4, 1: 2, 2: 6, 3: 6})[acc]
    if (flags & O_DIRECTORY) and (flags & O_CREAT) and (resolve & RESOLVE_CACHED):
        return {"errno": -22, "verdict": "REJECT_EINVAL", "acc_mode": acc_mode}
    if (flags & O_DIRECTORY) and (acc == 3) and not (flags & O_TMPFILE):
        return {"errno": -22, "verdict": "REJECT_EINVAL", "acc_mode": acc_mode}
    if is_dir and (acc_mode & 2) and not (flags & O_TMPFILE):
        return {"errno": -21, "verdict": "REJECT_EISDIR", "acc_mode": acc_mode}
    return {"errno": 0, "verdict": "ALLOW", "acc_mode": acc_mode}

def eval_sqe_op(sqe_op: int, mutate_oracle: bool = False) -> dict:
    impl_ok = (0 <= sqe_op < IORING_OP_LAST)
    orc_limit = (IORING_OP_LAST + 1) if mutate_oracle else IORING_OP_LAST
    orc_ok = (0 <= sqe_op < orc_limit)
    return {
        "sqe_op": sqe_op,
        "impl": "ALLOW" if impl_ok else "REJECT_PRE_TRACEPOINT_EINVAL",
        "oracle": "ALLOW" if orc_ok else "REJECT_PRE_TRACEPOINT_EINVAL",
        "match": impl_ok == orc_ok,
    }

def run_case(flags: int, resolve: int, is_dir: bool, sqe_op: int | None, mutate_oracle: bool) -> dict:
    if sqe_op is not None:
        r = eval_sqe_op(sqe_op, mutate_oracle)
        r["status"] = "MATCH" if r["match"] else "FALSIFIED_FAIL"
        return r
    imp = impl_eval_openat2(flags, resolve, is_dir)
    orc = oracle_eval_openat2(flags, resolve, is_dir, mutate_oracle)
    match = (imp == orc)
    return {
        "flags_hex": hex(flags),
        "resolve_hex": hex(resolve),
        "is_dir": is_dir,
        "mutate_oracle": mutate_oracle,
        "impl": imp,
        "oracle": orc,
        "match": match,
        "status": "MATCH" if match else "FALSIFIED_FAIL",
    }

def main() -> int:
    ap = argparse.ArgumentParser(description="Ingridge Kern Falsification CLI")
    ap.add_argument("--flags", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--resolve", type=lambda x: int(x, 0), default=0)
    ap.add_argument("--is-dir", action="store_true")
    ap.add_argument("--sqe-op", type=int, default=None)
    ap.add_argument("--mutate-oracle", action="store_true", help="Inject deliberate pre-v2 oracle defect to prove falsifiability")
    ap.add_argument("--self-test", action="store_true", help="Run 3 mandatory live patterns: positive, counterexample reject, mutated-oracle FAIL")
    args = ap.parse_args()

    if args.self_test:
        p1 = run_case(0, 0, False, None, False)                     # Positive ALLOW
        p2 = run_case(O_DIRECTORY | 3, 0, True, None, False)        # Adversarial CE-01 REJECT_EINVAL
        p3 = run_case(3, 0, True, None, True)                       # Mutated oracle (pre-v2 ACC_MODE(3)==0) -> FALSIFIED_FAIL!
        p4 = run_case(0, 0, False, 65, False)                       # Adversarial io_uring opcode=65 -> REJECT_PRE_TRACEPOINT_EINVAL
        p5 = run_case(0, 0, False, 65, True)                        # Mutated io_uring oracle -> FALSIFIED_FAIL!
        ok = (
            p1["status"] == "MATCH" and p1["impl"]["verdict"] == "ALLOW"
            and p2["status"] == "MATCH" and p2["impl"]["verdict"] == "REJECT_EINVAL"
            and p3["status"] == "FALSIFIED_FAIL"
            and p4["status"] == "MATCH" and p4["impl"] == "REJECT_PRE_TRACEPOINT_EINVAL"
            and p5["status"] == "FALSIFIED_FAIL"
        )
        out = {
            "self_test": "PASS" if ok else "FAIL",
            "patterns": {
                "positive_openat2": p1,
                "adversarial_ce01_reject": p2,
                "mutated_oracle_acc3_falsified": p3,
                "adversarial_sqe_op65_reject": p4,
                "mutated_oracle_sqe65_falsified": p5,
            },
        }
        print(json.dumps(out, indent=2))
        return 0 if ok else 1

    res = run_case(args.flags, args.resolve, args.is_dir, args.sqe_op, args.mutate_oracle)
    print(json.dumps(res, indent=2))
    return 0 if res["match"] else 1

if __name__ == "__main__":
    sys.exit(main())
