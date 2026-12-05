#!/usr/bin/env python3
"""Compare two kube-bench runs. Usage: audit-compare.py before.json after.json"""
import json
import sys


def load(path):
    d = json.load(open(path))
    t = d["Totals"]
    results = {r["test_number"]: (r["status"], r["test_desc"])
               for c in d["Controls"] for s in c["tests"] for r in s["results"]}
    return t, results


(bt, before), (at, after) = load(sys.argv[1]), load(sys.argv[2])
print("| Status | Before | After |\n|---|---|---|")
for s in ("pass", "fail", "warn", "info"):
    print(f"| {s.upper()} | {bt['total_' + s]} | {at['total_' + s]} |")
print("\n| Check | Before | After | Description |\n|---|---|---|---|")
for n, (status, desc) in after.items():
    old = before.get(n, ("-",))[0]
    if old != status:
        print(f"| {n} | {old} | {status} | {desc} |")
