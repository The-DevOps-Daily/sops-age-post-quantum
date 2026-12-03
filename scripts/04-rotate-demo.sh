#!/usr/bin/env bash
# The migration runbook, run end to end on a throwaway git repo:
#   0. a repo whose SOPS files are wrapped to two X25519 keys (a person and CI)
#   1. add post-quantum recipients next to them, `sops updatekeys`
#   2. CI decrypts with its new PQ identity only
#   3. drop the X25519 recipients, `sops updatekeys`
#   4. `sops rotate` so the data key changes
#   5. check what git history still exposes
#   6. roll back, and roll forward again
# Uses the stand-in for a future quantum attacker that we can actually run:
# the old X25519 private key. Output: results/rotate-demo.txt
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
B=$ROOT/bin
SOPS=$B/sops-3.13.3
INV="python3 $ROOT/scripts/01-inventory.py"
WORK=$ROOT/.work/rotate
OUT=$ROOT/results/rotate-demo.txt
rm -rf "$WORK" && mkdir -p "$WORK/keys" "$WORK/repo"
export HOME=$WORK XDG_CONFIG_HOME=$WORK/.config
unset SOPS_AGE_KEY SOPS_AGE_KEY_FILE SOPS_AGE_KEY_CMD SOPS_AGE_RECIPIENTS SOPS_AGE_SSH_PRIVATE_KEY_FILE SOPS_AGE_SSH_PRIVATE_KEY_CMD
fail() { echo "INVARIANT FAILED: $*"; exit 1; }
exec > >(sed -E -e "s#$WORK#\$WORK#g" -e 's/(age1pq1[a-z0-9]{8})[a-z0-9]{20,}/\1.../g' | tee "$OUT") 2>&1

step() { printf '\n=== %s\n' "$*"; }
pub() { sed -n 's/^# public key: //p' "$WORK/keys/$1.key"; }
as() { local key=$1; shift; SOPS_AGE_KEY_FILE=$WORK/keys/$key.key "$@"; }
rules() {  # rules KEYNAME... -> .sops.yaml with one rule for secrets/
  { echo "creation_rules:"; echo "  - path_regex: ^secrets/"; echo "    age:"
    for k in "$@"; do echo "      - $(pub "$k")"; done; } > .sops.yaml
}
# data_key FILE REV STANZA KEY: unwrap the sops data key of FILE at REV from its
# STANZA-type age block with KEY, print its sha256 (never the key).
data_key() {
  local d; d=$(mktemp -d -p "$WORK")
  git show "$2:$1" | python3 -c '
import base64, re, sys
text = sys.stdin.read().replace("\\n", "\n")
want, out = sys.argv[1], sys.argv[2]
n = 0
for body in re.findall(r"-----BEGIN AGE ENCRYPTED FILE-----(.*?)-----END AGE ENCRYPTED FILE-----", text, re.S):
    b64 = re.sub(r"[^A-Za-z0-9+/=]", "", body)
    raw = base64.b64decode(b64 + "=" * (-len(b64) % 4))
    if ("\n-> " + want + " ").encode() in b"\n" + raw.split(b"\n---")[0]:
        open(f"{out}/{n}.age", "wb").write(raw)
        n += 1
' "$3" "$d"
  local f key=""
  for f in "$d"/*.age; do  # one block per recipient; find the one this key opens
    if AGE_PQC_WARNINGS=SILENCE_I_KNOW_ITS_NOT_SAFE "$B/age-1.4.0" -d -i "$WORK/keys/$4.key" -o "$d/key" "$f" 2>/dev/null; then key=$d/key; break; fi
  done
  [ -n "$key" ] && [ "$(wc -c < "$key")" = 32 ] || { echo "data_key: no 32-byte key unwrapped" >&2; rm -rf "$d"; return 1; }
  sha256sum "$key" | cut -d' ' -f1
  rm -rf "$d"
}

step "0. keys: alice + ci, classic and post-quantum (age-keygen 1.4.0)"
for k in alice ci; do
  "$B/age-keygen-1.4.0" -pq=false -o "$WORK/keys/$k-x25519.key" 2>/dev/null
  "$B/age-keygen-1.4.0" -o "$WORK/keys/$k-pq.key" 2>/dev/null
done
ls "$WORK/keys"

cd "$WORK/repo"
git init -q -b main && git config user.name demo && git config user.email demo@example.invalid
rules alice-x25519 ci-x25519
mkdir secrets
cp "$ROOT/fixtures/secrets.yaml" secrets/app.yaml
printf 'DATABASE_URL=postgresql://app:9f2c1e7a@db.internal.example/app\nSTRIPE_SECRET_KEY=sk_test_51Hx9EXAMPLE\n' > secrets/app.env
printf '{"github_app_private_key": "-----BEGIN EXAMPLE KEY-----\\nMIIEexample\\n-----END EXAMPLE KEY-----", "webhook_secret": "whsec_EXAMPLE"}\n' > secrets/app.json
for f in secrets/*; do "$SOPS" encrypt -i "$f"; done
git add -A && git commit -qm "secrets, wrapped to X25519" && echo "commit: initial"
as alice-x25519 "$SOPS" set secrets/app.yaml '["session_secret"]' '"b1c3e5a7d9f2b4c6e8a0d2f4b6c8e0a2"'
git commit -qam "rotate session secret" && echo "commit: an ordinary edit"
$INV .

step "1. add PQ recipients next to the X25519 ones, then sops updatekeys"
rules alice-x25519 ci-x25519 alice-pq ci-pq
for f in secrets/*; do as alice-x25519 "$SOPS" updatekeys -y "$f" 2>&1 | grep -v -E '^[0-9/]+ [0-9:]+ Syncing' ; done
git add -A && git commit -qm "add post-quantum recipients" && echo "commit: mixed"
git show --stat --format= HEAD | tail -1
$INV .
[ "$(as ci-x25519 "$SOPS" decrypt --extract '["database"]["user"]' secrets/app.yaml)" = app ] && echo "ci X25519 key still decrypts: yes" || fail "ci X25519 key"
[ "$(as ci-pq "$SOPS" decrypt --extract '["database"]["user"]' secrets/app.yaml)" = app ] && echo "ci PQ key decrypts: yes" || fail "ci PQ key"

step "2. CI switches its secret to the PQ identity only"
for f in secrets/*; do as ci-pq "$SOPS" decrypt "$f" >/dev/null || fail "ci-pq on $f"; echo "ci-pq decrypts $f"; done

step "3. drop the X25519 recipients, sops updatekeys"
rules alice-pq ci-pq
for f in secrets/*; do as alice-pq "$SOPS" updatekeys -y "$f" 2>&1 | grep -v -E '^[0-9/]+ [0-9:]+ Syncing' ; done
git add -A && git commit -qm "drop X25519 recipients" && echo "commit: PQ only"
$INV . --history
echo
k_old=$(data_key secrets/app.yaml HEAD~1 X25519 ci-x25519)
k_new=$(data_key secrets/app.yaml HEAD mlkem768x25519 ci-pq)
echo "data key of secrets/app.yaml, short sha256:"
echo "  unwrapped from the X25519 stanza at HEAD~1 with ci-x25519: ${k_old:0:12}"
echo "  unwrapped from the PQ stanza at HEAD with ci-pq:           ${k_new:0:12}"
[ "$k_old" = "$k_new" ] || fail "expected updatekeys to keep the data key"
echo "  same data key: updatekeys re-wrapped it, it did not replace it"
if as ci-x25519 "$SOPS" decrypt secrets/app.yaml >/dev/null 2>&1; then fail "old X25519 key still decrypts HEAD"; fi
echo "old X25519 key decrypts HEAD directly: no"

step "4. sops rotate: new data key, values re-encrypted"
for f in secrets/*; do as alice-pq "$SOPS" rotate -i "$f"; done
git add -A && git commit -qm "rotate data keys" && echo "commit: rotated"
git show --stat --format= HEAD | tail -1
k_rot=$(data_key secrets/app.yaml HEAD mlkem768x25519 ci-pq)
echo "data key of secrets/app.yaml at HEAD, short sha256: ${k_rot:0:12}"
[ "$k_rot" != "$k_new" ] || fail "sops rotate kept the data key"
echo "  new data key: nothing in history unwraps it"
$INV . --history

step "5. what the old X25519 key still opens in git history"
git show HEAD~2:secrets/app.yaml > "$WORK/old.yaml"
as ci-x25519 "$SOPS" decrypt --input-type yaml --output-type json "$WORK/old.yaml" > "$WORK/old.json"
as ci-pq "$SOPS" decrypt --output-type json secrets/app.yaml > "$WORK/new.json"
python3 - "$WORK/old.json" "$WORK/new.json" <<'PY'
import json, sys
def leaves(d, p=""):
    for k, v in d.items():
        if isinstance(v, dict):
            yield from leaves(v, p + k + ".")
        else:
            yield p + k, v
old, new = dict(leaves(json.load(open(sys.argv[1])))), dict(leaves(json.load(open(sys.argv[2]))))
same = [k for k in new if old.get(k) == new[k]]
print(f"values in HEAD~2 readable with the old X25519 key: {len(old)}")
print(f"of the {len(new)} values at HEAD, identical to that old copy: {len(same)}")
sys.exit(0 if len(old) == 20 and len(same) == 20 else 1)
PY
rm -f "$WORK/old.yaml" "$WORK/old.json" "$WORK/new.json"

step "6. rollback: revert the last two commits, decrypt with the old CI key"
git revert --no-edit HEAD HEAD~1 >/dev/null && echo "reverted 'rotate data keys' and 'drop X25519 recipients'"
for f in secrets/*; do as ci-x25519 "$SOPS" decrypt "$f" >/dev/null || fail "rollback: ci-x25519 on $f"; echo "ci-x25519 decrypts $f again"; done
$INV . | sed -n '3,6p'
step "6b. roll forward: revert the reverts"
git revert --no-edit HEAD HEAD~1 >/dev/null && echo "re-applied"
for f in secrets/*; do as ci-pq "$SOPS" decrypt "$f" >/dev/null || fail "roll forward: ci-pq on $f"; echo "ci-pq decrypts $f"; done
$INV . | sed -n '3,6p'
echo
git log --format='%h %s' | cat
