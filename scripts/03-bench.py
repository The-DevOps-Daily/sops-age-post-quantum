#!/usr/bin/env python3
"""Measure what post-quantum age recipients cost a SOPS user: file size and
wall-clock time for encrypt and decrypt, X25519 vs ML-KEM-768 hybrid, at 1 to
50 recipients. Writes every raw sample to results/bench.json.

    python3 scripts/03-bench.py [--reps 20]

Timings are whole `sops` process runs, which is what a developer or a CI job
pays. X25519 and PQ runs are interleaved, and the order of the whole list is
reversed on every other round, so that drift on the host hits both alike.
"""
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
SOPS = os.path.join(BIN, "sops-3.13.3")
AGE = os.path.join(BIN, "age-1.4.0")
KEYGEN = os.path.join(BIN, "age-keygen-1.4.0")
WORK = os.path.join(ROOT, ".work", "bench")
FIXTURE = os.path.join(ROOT, "fixtures", "secrets.yaml")
COUNTS = [1, 5, 20, 50]
REPS = int(sys.argv[sys.argv.index("--reps") + 1]) if "--reps" in sys.argv else 20
WARMUP = 3


def sh(cmd, env=None, stdin=None):
    return subprocess.run(cmd, check=True, capture_output=True, env=env, input=stdin)


def keygen(kind, i):
    path = os.path.join(WORK, f"{kind}-{i}.key")
    sh([KEYGEN, "-o", path] + (["-pq=false"] if kind == "x25519" else []))
    pub = [l.split(": ", 1)[1] for l in open(path).read().splitlines() if l.startswith("# public key: ")][0]
    return path, pub


def timed(cmd, env, out_path=None):
    t0 = time.perf_counter()
    r = subprocess.run(cmd, env=env, capture_output=True)
    dt = (time.perf_counter() - t0) * 1000
    if r.returncode != 0:
        raise SystemExit(f"failed: {cmd[:3]} {r.stderr.decode()[:300]}")
    if out_path:
        with open(out_path, "wb") as f:
            f.write(r.stdout)
    return dt


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    base_env = {k: v for k, v in os.environ.items() if not k.startswith(("SOPS_", "AGE_", "XDG_"))}
    base_env["HOME"] = WORK  # keep sops away from the caller's ~/.ssh and keys.txt
    base_env["XDG_CONFIG_HOME"] = os.path.join(WORK, ".config")
    base_env["AGE_PQC_WARNINGS"] = "SILENCE_I_KNOW_ITS_NOT_SAFE"  # age CLI only, quiet stderr

    keys = {kind: [keygen(kind, i) for i in range(max(COUNTS))] for kind in ("x25519", "pq")}
    src = open(FIXTURE, "rb").read()
    stamp = hashlib.sha256(open(__file__, "rb").read() + src).hexdigest()[:16]
    result = {"stamp": stamp, "reps": REPS, "warmup": WARMUP,
              "order": "interleaved, reversed on odd rounds", "host": {"machine": platform.machine(), "kernel": platform.release(),
                       "cpu": cpu_model(), "nproc": os.cpu_count()},
              "versions": {"sops": sh([SOPS, "--version", "--disable-version-check"]).stdout.decode().split("\n")[0],
                           "age": sh([AGE, "--version"]).stdout.decode().strip()},
              "fixture_bytes": len(src), "sizes": [], "age_header": [], "samples": []}

    # 1. age itself: one file to N recipients, binary and armored.
    for n in COUNTS:
        for kind in ("x25519", "pq"):
            args = []
            for _, pub in keys[kind][:n]:
                args += ["-r", pub]
            binary = sh([AGE] + args, env=base_env, stdin=src).stdout
            armored = sh([AGE, "-a"] + args, env=base_env, stdin=src).stdout
            # payload = 16-byte nonce + plaintext + one 16-byte tag (fixture < 64 KiB)
            header = len(binary) - (16 + len(src) + 16)
            result["age_header"].append({"kind": kind, "n": n, "header_bytes": header,
                                         "file_bytes": len(binary), "armored_bytes": len(armored)})

    # 2. sops files: size, and the time to encrypt and decrypt them.
    files = {}
    for n in COUNTS:
        for kind in ("x25519", "pq"):
            path = os.path.join(WORK, f"{kind}-{n}.sops.yaml")
            recips = ",".join(pub for _, pub in keys[kind][:n])
            sh([SOPS, "encrypt", "--age", recips, "--input-type", "yaml", "--output-type", "yaml",
                "--output", path, FIXTURE], env=base_env)
            files[(kind, n)] = (path, recips)
            body = open(path, encoding="utf-8").read()
            meta = body[body.index("\nsops:"):]
            result["sizes"].append({"kind": kind, "n": n, "file_bytes": len(body.encode()),
                                    "sops_metadata_bytes": len(meta.encode())})

    null_out = os.path.join(WORK, "out.yaml")
    ops = []
    for n in COUNTS:
        for kind in ("x25519", "pq"):
            path, recips = files[(kind, n)]
            enc = [SOPS, "encrypt", "--age", recips, "--input-type", "yaml", "--output-type", "yaml", FIXTURE]
            ops.append((kind, n, "encrypt", enc, base_env))
            # sops tries the age keys in file order, so a CI key that matches the
            # last recipient is the worst case and the first is the best.
            for pos, idx in (("first", 0), ("last", n - 1)):
                if n == 1 and pos == "last":
                    continue
                env = dict(base_env, SOPS_AGE_KEY_FILE=keys[kind][idx][0])
                ops.append((kind, n, f"decrypt-{pos}", [SOPS, "decrypt", path], env))
    # process start-up floor: sops doing no crypto at all
    ops.append(("none", 0, "sops --version", [SOPS, "--version", "--disable-version-check"], base_env))

    for rep in range(-WARMUP, REPS):
        for kind, n, op, cmd, env in (ops if rep % 2 == 0 else ops[::-1]):
            dt = timed(cmd, env, null_out)
            if rep >= 0:
                result["samples"].append({"kind": kind, "n": n, "op": op, "rep": rep, "ms": round(dt, 2)})
        print(f"rep {rep} done", file=sys.stderr)

    out = os.path.join(ROOT, "results", "bench.json")
    with open(out, "w") as f:
        json.dump(result, f, indent=1)
    print(f"wrote {out} ({len(result['samples'])} samples, stamp {stamp})")


def cpu_model():
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith(("model name", "Model")):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


if __name__ == "__main__":
    main()
