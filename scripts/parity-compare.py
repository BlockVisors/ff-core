#!/usr/bin/env python3
"""Phase 0 parity gate: compare ff-parity outputs from several machines.

usage: parity-compare.py run-a.json run-b.json [...]
Every key under "digests" must match across all files, and each file must report
local_double_run_parity = true. Host info is printed but not compared. Exit 1 on any mismatch.
"""
import json, sys

def main(paths):
    if len(paths) < 2:
        sys.exit("need at least two parity files")
    runs = [(p, json.load(open(p))) for p in paths]
    ok = True
    for p, r in runs:
        print(f"{p}: {r['host']['arch']}/{r['host']['os']}  local_double_run_parity={r['local_double_run_parity']}")
        ok &= r["local_double_run_parity"] is True
    ref_path, ref = runs[0]
    for p, r in runs[1:]:
        for k, v in ref["digests"].items():
            if r["digests"].get(k) != v:
                ok = False
                print(f"MISMATCH {k}: {ref_path}={v} {p}={r['digests'].get(k)}")
    print("PARITY: 100%" if ok else "PARITY: FAILED")
    sys.exit(0 if ok else 1)

if __name__ == "__main__":
    main(sys.argv[1:])
