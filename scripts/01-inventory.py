#!/usr/bin/env python3
"""List every key a SOPS file's data key is wrapped to, and say which ones are
not post-quantum.

    python3 scripts/01-inventory.py [REPO_DIR] [--history] [--json] [--strict]

It reads the age stanza types inside each `enc` block instead of trusting the
recipient string, so plugin and tagged recipients are classified by what is
actually in the ciphertext. Standard library only; it never decrypts anything.

--history also walks every blob of every SOPS file in the git history, because
re-encrypting HEAD does not change the copies that clones, forks and backups
already hold.

--strict exits 1 if any file is wrapped to a non-PQ key, for use as a CI check.
"""
import base64
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

# age stanza types (first word after "->" in an age header) and what they are.
PQ_STANZAS = {"mlkem768x25519": "age PQ hybrid (age1pq1)",
              "mlkem768p256tag": "age PQ tagged (age1tagpq1)",
              "mlkem768p256tagv2": "age PQ tagged (age1tagpq1)",
              "scrypt": "age passphrase"}
CLASSIC_STANZAS = {"X25519": "age X25519 (age1)",
                   "ssh-ed25519": "age SSH Ed25519",
                   "ssh-rsa": "age SSH RSA",
                   "p256tag": "age P-256 tagged (age1tag1)",
                   "p256tagv2": "age P-256 tagged (age1tag1)",
                   "piv-p256": "age YubiKey/Secure Enclave",
                   "tpm-ecc": "age TPM"}

SKIP_DIRS = {".git", "node_modules", ".terraform", "vendor", ".venv"}
ARMOR_RE = re.compile(r"-----BEGIN AGE ENCRYPTED FILE-----(.*?)-----END AGE ENCRYPTED FILE-----", re.S)
ENC_VALUE_RE = re.compile(r"ENC\[AES256_GCM,data:[^\]]*\]")
LASTMOD_RE = re.compile(r"lastmodified[\"'_\s:=]*[\"']?(\d{4}-\d\d-\d\dT[\d:]+Z)")


def normalise(text):
    # JSON, dotenv and INI stores keep the armored block on one line with
    # literal "\n" escapes; turn them back into newlines.
    return text.replace("\\n", "\n")


def stanza_types(armored_body):
    """Return the stanza types in one armored age file's header."""
    b64 = re.sub(r"[^A-Za-z0-9+/=]", "", armored_body)
    try:
        raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    except ValueError:
        return ["unparseable"]
    header = raw.split(b"\n---", 1)[0].decode("latin-1")
    return [line[3:].split(" ")[0] for line in header.split("\n") if line.startswith("-> ")]


def classify(stanza):
    if stanza in PQ_STANZAS:
        return "pq"
    if stanza in CLASSIC_STANZAS:
        return "classic"
    return "unknown"


def other_keys(text):
    """Non-age key types in the sops metadata."""
    found = Counter()
    found["pgp"] = len(re.findall(r"(?:^|[\s\"_])fp[\"'\s:=]", text, re.M))
    found["aws_kms"] = len(set(re.findall(r"arn:aws[\w-]*:kms:[^\s\"',]+", text)))
    found["gcp_kms"] = len(set(re.findall(r"projects/[^\s\"']+/cryptoKeys/[^\s\"',]+", text)))
    found["azure_kv"] = len(re.findall(r"vault_url[\"'\s:=]", text))
    found["hc_vault"] = len(re.findall(r"vault_address[\"'\s:=]", text))
    return {k: v for k, v in found.items() if v}


def analyse(text):
    """Return None if text is not a SOPS file, else a summary dict."""
    if "ENC[AES256_GCM," not in text:
        return None
    norm = normalise(text)
    lm = LASTMOD_RE.search(norm)
    if not lm or "mac" not in norm:
        return None  # mentions the format (source code, docs) but has no sops metadata
    stanzas = []
    for body in ARMOR_RE.findall(norm):
        stanzas.extend(stanza_types(body))
    by_type = Counter(stanzas)
    classes = Counter(classify(s) for s in stanzas)
    others = other_keys(norm)
    if classes["classic"] or others.get("pgp"):
        verdict = "MIXED" if classes["pq"] else "CLASSIC"
    elif classes["pq"]:
        verdict = "PQ-ONLY"
    elif others:
        verdict = "KMS-ONLY"
    else:
        verdict = "UNKNOWN"
    values = set(v for v in ENC_VALUE_RE.findall(text))
    return {"verdict": verdict, "stanzas": dict(by_type), "other_keys": others,
            "lastmodified": lm.group(1), "_values": values}


def recipient_kind(r):
    if r.startswith("age1pq1"):
        return "pq"
    if r.startswith("age1tagpq1"):
        return "pq"
    if r.startswith("age1"):
        # bech32 data never contains "1", so a second "1" means a plugin name
        return "classic" if r.count("1") == 1 or r.startswith("age1tag1") else "plugin"
    if r.startswith("ssh-"):
        return "classic"
    return "unknown"


def sops_config_rules(path):
    text = open(path, encoding="utf-8", errors="replace").read()
    recips = re.findall(r"(age1[0-9a-z]+|ssh-(?:ed25519|rsa) [A-Za-z0-9+/=]+)", text)
    kinds = Counter(recipient_kind(r) for r in recips)
    pgp = len(set(re.findall(r"\b[0-9A-Fa-f]{40}\b", text)))
    kms = len(set(re.findall(r"arn:aws[\w-]*:kms:[^\s\"',]+|projects/[^\s\"']+/cryptoKeys/[^\s\"',]+", text)))
    if pgp:
        kinds["pgp"] = pgp
    if kms:
        kinds["kms"] = kms
    return kinds


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield os.path.join(dirpath, name)


def scan_tree(root):
    files, configs = {}, {}
    for path in walk(root):
        rel = os.path.relpath(path, root)
        if os.path.basename(path) == ".sops.yaml":
            configs[rel] = dict(sops_config_rules(path))
            continue
        try:
            if os.path.getsize(path) > 5_000_000:
                continue
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        info = analyse(text)
        if info:
            files[rel] = info
    return files, configs


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], check=True,
                          capture_output=True, text=True).stdout


def scan_history(root, head_files):
    """Every distinct blob of every path that was ever a SOPS file."""
    log = git(root, "log", "--all", "--no-renames", "--raw", "--no-abbrev", "--format=")
    blobs = defaultdict(set)
    for line in log.splitlines():
        m = re.match(r"^:\d+ \d+ [0-9a-f]+ ([0-9a-f]+) [AMT]\t(.+)$", line)
        if m:
            blobs[m.group(2)].add(m.group(1))
    out = {}
    for path, shas in sorted(blobs.items()):
        versions = []
        for sha in shas:
            text = git(root, "cat-file", "-p", sha)
            info = analyse(text)
            if info:
                versions.append((sha, info))
        if not versions:
            continue
        classic = [(s, i) for s, i in versions if i["verdict"] in ("CLASSIC", "MIXED")]
        head = head_files.get(path)
        # Identical ENC[...] strings (same data, IV and tag) can only come from
        # the same data key, so a classic blob that shares one with HEAD means
        # HEAD's data key is still wrapped to a classic key somewhere in history.
        # Absence is weaker evidence: a version where every value changed shares
        # no ciphertext with HEAD even under the same data key. (sops edit and
        # sops set keep the ciphertext of values they did not change; checked
        # with sops 3.13.3.)
        shared = 0
        if head:
            shared = sum(1 for _, i in classic if i["_values"] & head["_values"])
        out[path] = {"versions": len(versions), "classic_versions": len(classic),
                     "head_verdict": head["verdict"] if head else "DELETED",
                     "classic_versions_sharing_head_ciphertext": shared}
    return out


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    root = os.path.abspath(args[0] if args else ".")
    files, configs = scan_tree(root)
    history = scan_history(root, files) if "--history" in argv else None
    if "--json" in argv:
        clean = {k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")} for k, v in files.items()}
        print(json.dumps({"root": root, "files": clean, "sops_configs": configs,
                          "history": history}, indent=2, sort_keys=True))
        if "--strict" in argv and any(i["verdict"] in ("CLASSIC", "MIXED", "UNKNOWN") for i in files.values()):
            sys.exit(1)
        return
    print(f"SOPS files under {os.path.basename(root) or root}: {len(files)}\n")
    w = max([len(p) for p in files] + [4])
    print(f"{'file':<{w}}  {'verdict':<8}  {'lastmodified':<20}  wrapped to")
    for path in sorted(files):
        i = files[path]
        parts = [f"{n}x {s}" for s, n in sorted(i["stanzas"].items())]
        parts += [f"{n}x {k}" for k, n in sorted(i["other_keys"].items())]
        print(f"{path:<{w}}  {i['verdict']:<8}  {i['lastmodified'] or '-':<20}  {', '.join(parts)}")
    totals = Counter(i["verdict"] for i in files.values())
    print("\nfiles by verdict: " + ", ".join(f"{k} {v}" for k, v in sorted(totals.items())))
    for path, kinds in sorted(configs.items()):
        print(f"{path}: recipients by kind: " + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())))
    if history is not None:
        print("\ngit history (all refs):")
        hw = max([len(p) for p in history] + [4])
        print(f"{'file':<{hw}}  {'HEAD':<8}  versions  classic  classic sharing HEAD ciphertext")
        for path, h in history.items():
            print(f"{path:<{hw}}  {h['head_verdict']:<8}  {h['versions']:>8}  {h['classic_versions']:>7}  "
                  f"{h['classic_versions_sharing_head_ciphertext']:>7}")
        n = sum(h["classic_versions"] for h in history.values())
        print(f"\n{n} historical file versions have a data key wrapped to a non-PQ key.")
    if "--strict" in argv:
        bad = sorted(p for p, i in files.items() if i["verdict"] in ("CLASSIC", "MIXED", "UNKNOWN"))
        if bad:
            print(f"\nstrict: {len(bad)} file(s) not post-quantum: " + ", ".join(bad), file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
