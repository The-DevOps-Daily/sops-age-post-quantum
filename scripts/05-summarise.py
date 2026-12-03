#!/usr/bin/env python3
"""Turn results/bench.json into results/bench.md: sizes and timings, X25519
vs post-quantum, with medians and spread. Refuses an unstamped file."""
import json
import os
import statistics

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
d = json.load(open(os.path.join(ROOT, "results", "bench.json")))
if not d.get("stamp") or not d.get("samples"):
    raise SystemExit("bench.json has no stamp or no samples; re-run 03-bench.py")


def pct(xs, p):
    xs = sorted(xs)
    k = (len(xs) - 1) * p
    f = int(k)
    return xs[f] + (xs[min(f + 1, len(xs) - 1)] - xs[f]) * (k - f)


groups = {}
for s in d["samples"]:
    groups.setdefault((s["kind"], s["n"], s["op"]), []).append(s["ms"])

lines = [f"# Bench summary (stamp {d['stamp']})", "",
         f"Host: {d['host']['cpu'] or d['host']['machine']}, {d['host']['nproc']} CPUs, kernel {d['host']['kernel']}. "
         f"{d['versions']['sops']}, age {d['versions']['age']}. {d['reps']} timed runs per cell after {d['warmup']} warm-up rounds, "
         f"X25519 and PQ interleaved. Fixture: {d['fixture_bytes']} bytes, 20 values.", ""]

lines += ["## SOPS file size (YAML, 20 values)", "",
          "| recipients | X25519 file | PQ file | PQ / X25519 | X25519 metadata per recipient | PQ metadata per recipient |",
          "|---:|---:|---:|---:|---:|---:|"]
sz = {(r["kind"], r["n"]): r for r in d["sizes"]}
for n in sorted({r["n"] for r in d["sizes"]}):
    x, p = sz[("x25519", n)], sz[("pq", n)]
    lines.append(f"| {n} | {x['file_bytes']:,} B | {p['file_bytes']:,} B | {p['file_bytes']/x['file_bytes']:.1f}x | "
                 f"{x['sops_metadata_bytes']/n:,.0f} B | {p['sops_metadata_bytes']/n:,.0f} B |")

lines += ["", "## Plain age file, one header for all recipients", "",
          "| recipients | X25519 header | PQ header | PQ header per recipient |", "|---:|---:|---:|---:|"]
ah = {(r["kind"], r["n"]): r for r in d["age_header"]}
for n in sorted({r["n"] for r in d["age_header"]}):
    x, p = ah[("x25519", n)], ah[("pq", n)]
    lines.append(f"| {n} | {x['header_bytes']:,} B | {p['header_bytes']:,} B | {p['header_bytes']/n:,.0f} B |")

lines += ["", "## Wall-clock time per sops run (ms)", "",
          "| recipients | operation | X25519 median (p25-p75) | PQ median (p25-p75) | PQ - X25519 median |",
          "|---:|---|---:|---:|---:|"]
for n in sorted({k[1] for k in groups if k[1]}):
    for op in ("encrypt", "decrypt-first", "decrypt-last"):
        if ("x25519", n, op) not in groups:
            continue
        x, p = groups[("x25519", n, op)], groups[("pq", n, op)]
        mx, mp = statistics.median(x), statistics.median(p)
        lines.append(f"| {n} | {op} | {mx:.0f} ({pct(x,.25):.0f}-{pct(x,.75):.0f}) | "
                     f"{mp:.0f} ({pct(p,.25):.0f}-{pct(p,.75):.0f}) | {mp-mx:+.0f} |")
v = groups[("none", 0, "sops --version")]
lines += ["", f"Floor: `sops --version` (no crypto) median {statistics.median(v):.0f} ms "
          f"(p25-p75 {pct(v,.25):.0f}-{pct(v,.75):.0f})."]

out = os.path.join(ROOT, "results", "bench.md")
open(out, "w").write("\n".join(lines) + "\n")
print("\n".join(lines))
