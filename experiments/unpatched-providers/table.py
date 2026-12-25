#!/usr/bin/env python3
"""Print results/*.json as one Markdown table. Usage: table.py"""

import json
import pathlib

print("| Algorithm | Machine | Case | A | B: runs with residue (patterns in every run) | C | D | Verdict |")
print("|---|---|---|---|---|---|---|---|")
times, cold = [], ["\n| Without preparation outside the locked memory | Machine | Case | 10 runs ended with |", "|---|---|---|---|"]
for path in sorted((pathlib.Path(__file__).parent / "results").glob("*.json")):
    d = json.loads(path.read_text())
    machine = next(m for m in ("aarch64", "x86_64-noavx", "x86_64-avx2", "x86_64-avx512") if path.stem.endswith(m))
    name = path.stem.removesuffix("-" + machine)
    demand = {(v, r[1]): r for v, rs in d["demand"].items() for r in rs}
    for case, verdict in d["verdict"].items():
        r = {v: d["residue"][f"{v}/{case}"] for v in ("null", "B", "C", "D")}
        runs = r["B"]["runs"]
        control = min(x["control_a_complete"] for x in r.values())
        b = f"{r['B']['runs_with_residue']}/{runs} ({len(r['B']['patterns_in_every_run'])} of {d['patterns']})"
        c, dd = (f"{r[v]['runs_with_residue']}/{runs}" for v in "CD")
        print(f"| {name} | {machine} | {case} | {control}/{runs} | {b} | {c} | {dd} | {verdict} |")
    for case, ends in d.get("cold", {}).items():
        ends = "; ".join(f"{n}x {end}".rstrip(": ") for end, n in ends.items())
        cold.append(f"| {name} | {machine} | {case} | {ends} |")
    need = " / ".join(
        "{} + {}".format(*(max(int(x.split("=")[1]) for k, r in demand.items() if k[0] == v for x in r if x.startswith(field)) for field in ("stack=", "heap=")))
        for v in ("original", "patched")
    )
    for size in d["time"]["B"]:
        t = [d["time"][v][size] for v in "BCD"]
        micros = " / ".join(f"{x['median_us'] / 1000:.3g}" for x in t)
        rss = " / ".join(x["peak_rss"].removesuffix(" kB") for x in t)
        times.append(f"| {name} | {machine} | {size} | {micros} | {rss} | {need} |")
for line in cold:
    print(line)
print("\n| Algorithm | Machine | Timed call | Time B / C / D (ms) | Peak RSS B / C / D (kB) | Stack + heap demand (bytes) original / patched |")
print("|---|---|---|---|---|---|")
print("\n".join(times))
