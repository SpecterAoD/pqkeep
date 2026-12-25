#!/usr/bin/env python3
"""Run the experiment: one fresh process per run, variants interleaved.
Usage: measure.py <algorithm> <original> <patched> <out> [runs]

Fixed before measuring:
  A passes if every pattern is found on the stack and in the heap in every run (of B, C and D alike).
  B counts as reproducible if at least one pattern is found in every run.
  C passes if no pattern is found anywhere outside the sealed memory in any run.
Any failed process aborts the whole measurement, except in the separate "cold" runs of whole files: these call the
original crate in locked memory without the preparation outside it, and only record how the process ended.
"""

import collections
import concurrent.futures
import json
import os
import pathlib
import platform
import resource
import statistics
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
CASES = {
    "aes-gcm": ["success", "wrong-tag"],
    "ml-kem-768": ["success", "rejected"],
    "argon2id-p1": ["success"],
    "argon2id-p4": ["success"],
    "argon2id-p4-threads": ["success"],
    "age-pq": ["encrypt", "decrypt", "damaged", "empty-chunk", "bad-mac"],
    "argon2id-256m": ["success"],
    "argon2id-1g": ["success"],
    "hkdf-hmac": ["success", "wrong-mac"],
    "x25519": ["success"],
    "ed25519": ["success"],
    "ml-dsa-65": ["success"],
    "base64-json": ["encode", "decode", "damaged"],
    "openpgp-pqc": ["encrypt", "decrypt", "damaged", "sign"],
}
COLD = ["age-pq"]
FULL = ["age-pq", "openpgp-pqc"]


def call(*args):
    done = subprocess.run([str(a) for a in args], capture_output=True, text=True, check=False)
    if done.returncode:
        sys.exit(f"{args}: exit {done.returncode}\n{done.stderr}")
    return [line.split("\t") for line in done.stdout.splitlines()]


def one_run(probe, algorithm, guard, case, needles, external):
    rows = call(probe, "residue", algorithm, guard, case, needles, external)
    if rows[-1] != ["done", "ok=true"]:
        sys.exit(f"{probe} {guard} {case}: {rows[-1]}")
    found = {r[1] for r in rows if r[0] == "result" and any(int(n) for n in r[2:5])}
    control = [r for r in rows if r[0] == "control"]
    expected = len(needles.read_text().splitlines())
    if len(control) != expected or sum(r[0] == "result" for r in rows) != expected:
        sys.exit("incomplete output")
    return found, all(int(r[2]) and int(r[3]) for r in control)


def ending(probe, algorithm, guard, cases, needles, external, runs=10):
    out = {}
    for case in cases:
        args = [str(a) for a in (probe, "residue", algorithm, guard, case, needles, external)]
        ends = collections.Counter()
        for _ in range(runs):
            done = subprocess.run(args, capture_output=True, text=True, check=False)
            ends[f"exit {done.returncode}: {done.stderr.strip()[:300]}"] += 1
        out[case] = dict(ends)
    return out


def cpu_flags():
    text = pathlib.Path("/proc/cpuinfo").read_text()
    line = next(l for l in text.splitlines() if l.lower().startswith(("flags", "features")))
    wanted = ["aes", "pclmulqdq", "pmull", "avx", "avx2", "avx512f", "vaes", "vpclmulqdq", "sve"]
    return [f for f in wanted if f in line.split(":")[1].split()]


def summarise(tally, runs):
    out = {}
    for (variant, case), (found, controls) in tally.items():
        per_needle = collections.Counter(n for f in found for n in f)
        out[f"{variant}/{case}"] = {
            "runs": runs,
            "runs_with_residue": sum(bool(f) for f in found),
            "patterns_in_every_run": sorted(n for n, c in per_needle.items() if c == runs),
            "patterns_in_some_runs": {n: c for n, c in sorted(per_needle.items()) if c < runs},
            "control_a_complete": sum(controls),
        }
    return out


def verdict(result, case, runs):
    rows = {v: result[f"{v}/{case}"] for v in ("null", "B", "C", "D")}
    if any(r["control_a_complete"] != runs for r in rows.values()) or rows["null"]["runs_with_residue"]:
        return "undecidable"
    if rows["C"]["runs_with_residue"]:
        return "failed"
    return "passed" if rows["B"]["patterns_in_every_run"] else "undecidable"


def timing(variants, algorithm):
    out = {}
    for name, (probe, guard, _, external) in variants.items():
        values = collections.defaultdict(list)
        for _ in range(5):
            for _, _, size, micros, rss in call(probe, "time", algorithm, guard, external):
                values[size].append((float(micros), rss))
        out[name] = {
            size: {"median_us": statistics.median(v[0] for v in vs), "peak_rss": vs[-1][1]}
            for size, vs in values.items()
        }
    return out


def main():
    # Aborts are expected in some runs. 1, because 0 does not stop a core pattern that pipes to a program.
    resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
    algorithm = sys.argv[1]
    original, patched, out = (pathlib.Path(a).resolve() for a in sys.argv[2:5])
    runs = int(sys.argv[5]) if len(sys.argv) > 5 else 100
    cases = CASES[algorithm]
    work = out.with_suffix(".work")
    # Each binary has its own files: the original age also draws random "grease", so the bytes differ.
    inputs = {}
    for name, probe in (("original", original), ("patched", patched)):
        call(sys.executable, HERE / "needles.py", algorithm.removesuffix("-threads"), work / name, probe)
        inputs[name] = (work / name / "needles", work / name / "external")
    variants = {
        "B": (original, "direct", *inputs["original"]),
        "C": (original, "run", *inputs["original"]),
        "D": (patched, "run", *inputs["patched"]),
    }
    tally = collections.defaultdict(lambda: ([], []))
    jobs = [
        (name, case, probe, guard, needles, external)
        for _ in range(runs)
        for case in cases
        for name, (probe, guard, needles, external) in [*variants.items(), ("null", variants["B"])]
    ]
    # One process per core: every run is its own process, they share nothing. Timing below runs alone.
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        futures = [
            pool.submit(one_run, probe, algorithm, guard, "null" if name == "null" else case, needles, external)
            for name, case, probe, guard, needles, external in jobs
        ]
        try:
            for (name, case, *_), future in zip(jobs, futures):
                found, control = future.result()
                tally[name, case][0].append(found)
                tally[name, case][1].append(control)
        except SystemExit:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
    result = summarise(tally, runs)
    report = {
        "algorithm": algorithm,
        "runs": runs,
        "machine": platform.machine(),
        "kernel": platform.release(),
        "cpu_features": cpu_flags(),
        "commit": subprocess.check_output(["git", "-C", HERE, "rev-parse", "HEAD"], text=True).strip(),
        "patterns": len(inputs["original"][0].read_text().splitlines()),
        "verdict": {case: verdict(result, case, runs) for case in cases},
        "residue": result,
        "demand": {
            n: [row for case in ["null", *cases] for row in call(p, "demand", algorithm, case, inputs[n][1])]
            for n, p in [("original", original), ("patched", patched)]
        },
        "time": timing(variants, algorithm),
    }
    if algorithm in COLD:
        report["cold"] = ending(original, algorithm, "run-cold", cases, *inputs["original"])
    if algorithm in FULL:
        report["full"] = ending(original, algorithm, "run-full", cases, *inputs["original"])
    out.write_text(json.dumps(report, indent=1) + "\n")
    print(json.dumps({k: report[k] for k in ("verdict", "time")}, indent=1))


if __name__ == "__main__":
    main()
