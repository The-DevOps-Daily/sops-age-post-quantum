#!/usr/bin/env python3
"""List every key a SOPS file's data key is wrapped to, and say which ones are
not post-quantum.

    python3 scripts/01-inventory.py [REPO_DIR] [--history] [--json] [--strict] [--allow-kms]

It reads the age stanza types inside each `enc` block instead of trusting the
recipient string, so plugin and tagged recipients are classified by what is
actually in the ciphertext. Standard library only; it never decrypts anything.

Verdicts:
  PQ-ONLY   every age stanza is post-quantum, no other key types
  MIXED     post-quantum and classic wrapping in the same file
  CLASSIC   only classic wrapping (X25519, SSH, P-256, PGP, Azure Key Vault RSA)
  UNKNOWN   an age stanza type this script does not know, or no keys found
  KMS       AWS KMS, GCP KMS or Vault transit wrapping. AWS and GCP KMS, as
            SOPS uses them, wrap with a symmetric key inside the provider;
            Vault transit depends on the key type. Not assessed here; combined
            with age stanzas it shows as PQ+KMS
  GROUPS    several key groups (Shamir threshold): one stanza unwraps only a
            share of the data key, so the file is not assessed
The scope is the common single key group.

--history also reads every blob of every SOPS file in the git history (all
refs, including merges), because re-encrypting the current files does not
change the copies that clones, forks and backups already hold.

--strict exits 1 if any file is not PQ-ONLY (KMS and PQ+KMS pass only with
--allow-kms), or if a candidate file could not be read. For CI.
"""
import base64
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict

# age stanza types (first word after "->" in an age header). The classic list
# follows age v1.4.0's cmd/age/pqc.go.
PQ_STANZAS = {"mlkem768x25519", "mlkem768p256tag", "mlkem768p256tagv2", "scrypt"}
CLASSIC_STANZAS = {"X25519", "ssh-ed25519", "ssh-rsa", "p256tag", "p256tagv2", "piv-p256",
                   "tpm-ecc", "tlock", "ledger-k256", "gpg-v1", "resign-pkesk-v1"}
PASSING = {"PQ-ONLY"}
PASSING_WITH_KMS = {"PQ-ONLY", "KMS", "PQ+KMS"}

SKIP_DIRS = {".git", "node_modules", ".terraform", "vendor", ".venv"}
MAX_BYTES = 5_000_000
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
    found["azure_kv"] = len(re.findall(r"vault_url[\"'\s:=]", text))  # SOPS wraps with RSA-OAEP-256
    found["aws_kms"] = len(set(re.findall(r"arn:aws[\w-]*:kms:[^\s\"',]+", text)))
    found["gcp_kms"] = len(set(re.findall(r"projects/[^\s\"']+/cryptoKeys/[^\s\"',]+", text)))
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
    classic = classes["classic"] + others.get("pgp", 0) + others.get("azure_kv", 0)
    kms = sum(others.get(k, 0) for k in ("aws_kms", "gcp_kms", "hc_vault"))
    if classes["unknown"]:
        verdict = "UNKNOWN"
    elif classic:
        verdict = "MIXED" if classes["pq"] else "CLASSIC"
    elif classes["pq"]:
        verdict = "PQ+KMS" if kms else "PQ-ONLY"
    elif kms:
        verdict = "KMS"
    else:
        verdict = "UNKNOWN"
    groups = re.search(r"key_groups|shamir_threshold[\"'\s:=]+[\"']?([2-9]|\d\d)", norm) is not None
    if groups:
        verdict = "GROUPS"
    values = set(ENC_VALUE_RE.findall(text))
    # For history: does any single stanza in this version unwrap the whole data
    # key with classic cryptography? Independent of the verdict, so an unknown
    # stanza next to an X25519 one still counts.
    has_classic = bool(classic) and not groups
    return {"verdict": verdict, "stanzas": dict(by_type), "other_keys": others,
            "lastmodified": lm.group(1), "key_groups": groups, "_values": values,
            "_has_classic": has_classic}


def recipient_kind(r):
    if r.startswith(("age1pq1", "age1tagpq1")):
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
    azure = len(re.findall(r"vault\.azure\.net", text))
    for name, n in (("pgp", pgp), ("kms", kms), ("azure_kv", azure)):
        if n:
            kinds[name] = n
    return kinds


def walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            yield os.path.join(dirpath, name)


def contains(path, marker, chunk=1 << 20):
    """Stream a large file looking for marker, without loading it whole."""
    tail = b""
    with open(path, "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                return False
            if marker in tail + block:
                return True
            tail = block[-len(marker):]


def scan_tree(root):
    files, configs, skipped = {}, {}, {}
    for path in walk(root):
        rel = os.path.relpath(path, root)
        if os.path.basename(path) == ".sops.yaml":
            configs[rel] = dict(sops_config_rules(path))
            continue
        try:
            if os.path.getsize(path) > MAX_BYTES:
                if contains(path, b"ENC[AES256_GCM,"):
                    skipped[rel] = f"larger than {MAX_BYTES} bytes"
                continue
            with open(path, "rb") as f:
                text = f.read().decode("utf-8", errors="replace")
        except OSError as e:
            skipped[rel] = f"unreadable: {e.strerror}"
            continue
        info = analyse(text)
        if info:
            files[rel] = info
    return files, configs, skipped


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], check=True, capture_output=True).stdout


def scan_history(root, current):
    """Every distinct blob of every path that was ever a SOPS file, on any ref."""
    # -z: NUL-separated paths; -m: also list what merges introduced.
    raw = git(root, "log", "--all", "-m", "--no-renames", "--raw", "-z", "--no-abbrev", "--format=")
    blobs = defaultdict(set)
    parts = raw.split(b"\0")
    i = 0
    while i < len(parts) - 1:
        meta = parts[i].lstrip(b"\n")
        if meta.startswith(b":"):
            fields = meta[1:].split(b" ")
            if len(fields) >= 5 and fields[4][:1] in (b"A", b"M", b"T"):
                blobs[parts[i + 1].decode("utf-8", errors="replace")].add(fields[3].decode())
            i += 2
        else:
            i += 1
    out = {}
    for path, shas in sorted(blobs.items()):
        versions = []
        for sha in shas:
            data = git(root, "cat-file", "-p", sha)
            if b"ENC[AES256_GCM," not in data:
                continue
            info = analyse(data.decode("utf-8", errors="replace"))
            if info:
                versions.append((sha, info))
        if not versions:
            continue
        classic = [(s, i) for s, i in versions if i["_has_classic"]]
        now = current.get(path)
        # Identical ENC[...] strings (same data, IV and tag) are strong evidence
        # of the same data key: under a different key the chance of a match is
        # negligible. So a classic version that shares one with the current file
        # means the current data key is still wrapped to a classic key in
        # history. A zero is weaker evidence: a version in which every value
        # changed shares no ciphertext even under the same data key. (sops edit
        # and sops set keep the ciphertext of values they did not change.)
        shared = sum(1 for _, i in classic if now and i["_values"] & now["_values"])
        out[path] = {"versions": len(versions), "classic_versions": len(classic),
                     "current_verdict": now["verdict"] if now else "DELETED",
                     "classic_versions_sharing_current_ciphertext": shared}
    return out


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    root = os.path.abspath(args[0] if args else ".")
    files, configs, skipped = scan_tree(root)
    history = scan_history(root, files) if "--history" in argv else None
    passing = PASSING_WITH_KMS if "--allow-kms" in argv else PASSING
    bad = sorted(p for p, i in files.items() if i["verdict"] not in passing)
    if "--json" in argv:
        clean = {k: {kk: vv for kk, vv in v.items() if not kk.startswith("_")} for k, v in files.items()}
        print(json.dumps({"root": root, "files": clean, "sops_configs": configs, "skipped": skipped,
                          "history": history}, indent=2, sort_keys=True))
    else:
        print(f"SOPS files under {os.path.basename(root) or root}: {len(files)}\n")
        w = max([len(p) for p in files] + [4])
        print(f"{'file':<{w}}  {'verdict':<8}  {'lastmodified':<20}  wrapped to")
        for path in sorted(files):
            i = files[path]
            parts = [f"{n}x {s}" for s, n in sorted(i["stanzas"].items())]
            parts += [f"{n}x {k}" for k, n in sorted(i["other_keys"].items())]
            if i["key_groups"]:
                parts.append("several key groups: one stanza unwraps only a share")
            print(f"{path:<{w}}  {i['verdict']:<8}  {i['lastmodified']:<20}  {', '.join(parts)}")
        totals = Counter(i["verdict"] for i in files.values())
        print("\nfiles by verdict: " + ", ".join(f"{k} {v}" for k, v in sorted(totals.items())))
        for path, kinds in sorted(configs.items()):
            print(f"{path}: recipients by kind: " + ", ".join(f"{k} {v}" for k, v in sorted(kinds.items())))
        for path, why in sorted(skipped.items()):
            print(f"skipped {path}: {why}")
        if history is not None:
            print("\ngit history (all refs):")
            hw = max([len(p) for p in history] + [4])
            print(f"{'file':<{hw}}  {'now':<8}  versions  classic  classic sharing current ciphertext")
            for path, h in history.items():
                print(f"{path:<{hw}}  {h['current_verdict']:<8}  {h['versions']:>8}  {h['classic_versions']:>7}  "
                      f"{h['classic_versions_sharing_current_ciphertext']:>7}")
            n = sum(h["classic_versions"] for h in history.values())
            print(f"\n{n} file versions in git history have a data key wrapped to a non-PQ key.")
    if "--strict" in argv and (bad or skipped):
        print(f"\nstrict: {len(bad)} file(s) not post-quantum, {len(skipped)} skipped: "
              + ", ".join(bad + sorted(skipped)), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main(sys.argv[1:])
