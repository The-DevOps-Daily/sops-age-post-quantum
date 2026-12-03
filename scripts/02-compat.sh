#!/usr/bin/env bash
# What works and what breaks when post-quantum age keys meet SOPS.
# Every case states the exit code it expects; the script fails if any case
# surprises it. Output goes to results/compat.txt with long keys shortened.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
B=$ROOT/bin
OUT=$ROOT/results/compat.txt
WORK=$ROOT/.work/compat
rm -rf "$WORK" && mkdir -p "$WORK" && cd "$WORK"
# Isolate from the caller's keys: sops also looks in ~/.ssh and ~/.config/sops.
export HOME=$WORK
unset SOPS_AGE_KEY SOPS_AGE_KEY_FILE SOPS_AGE_KEY_CMD SOPS_AGE_RECIPIENTS AGE_PQC_REQUIRED AGE_PQC_WARNINGS
mkdir -p plugin-bin && cp "$B/age-plugin-pq-1.4.0" plugin-bin/age-plugin-pq

short() {
  sed -E -e "s#$WORK#\$WORK#g" \
    -e 's/(age1pq1[a-z0-9]{8})[a-z0-9]{20,}/\1.../g' \
    -e 's/(age1[a-z0-9]{8})[a-z0-9]{40,}/\1.../g'
}

pass=0; surprise=0
: > "$OUT"
{
  echo "# compat run $(date -u +%FT%TZ) on $(uname -m)"
  echo "# scripts sha256: $(cat "$ROOT"/scripts/02-compat.sh | sha256sum | cut -c1-16)"
  for b in "$B"/*; do echo "# $(basename "$b"): $("$b" --version 2>&1 | head -1)"; done
} >> "$OUT"

# case NAME EXPECTED_RC -- command...
case_() {
  local name=$1 want=$2; shift 3
  local out rc
  out=$("$@" 2>&1); rc=$?
  local status=ok
  if [ "$rc" = "$want" ] || { [ "$want" = nonzero ] && [ "$rc" != 0 ]; }; then pass=$((pass+1)); else status=SURPRISE; surprise=$((surprise+1)); fi
  {
    echo
    echo "## $name"
    echo "expected rc=$want, got rc=$rc [$status]"
    echo "$out" | short | head -14
  } >> "$OUT"
  printf '%-9s %s (rc=%s)\n' "$status" "$name" "$rc"
}

# Keys: one classic X25519 pair, one post-quantum pair (age 1.4 default).
"$B/age-keygen-1.4.0" -o pq.key 2>/dev/null
"$B/age-keygen-1.4.0" -pq=false -o x.key 2>/dev/null
"$B/age-plugin-pq-1.4.0" -identity -o pq-plugin.key pq.key 2>/dev/null
PQ=$(sed -n 's/^# public key: //p' pq.key)
X=$(sed -n 's/^# public key: //p' x.key)
cat x.key pq.key > both.key
cp "$ROOT/fixtures/secrets.yaml" plain.yaml
{
  echo
  echo "## key sizes"
  echo "X25519 recipient chars: ${#X}"
  echo "PQ recipient chars:     ${#PQ}"
  echo "X25519 identity chars:  $(grep -v '^#' x.key | tr -d '\n' | wc -c)"
  echo "PQ identity chars:      $(grep -v '^#' pq.key | tr -d '\n' | wc -c)"
  echo "age-keygen 1.4.0 default prefix: $(grep -v '^#' pq.key | cut -c1-19)"
} >> "$OUT"

# --- age CLI 1.4.0 behaviour ---------------------------------------------
case_ "age 1.4.0 encrypts to X25519 with a warning" 0 -- "$B/age-1.4.0" -r "$X" -o m.x.age plain.yaml
case_ "age 1.4.0 AGE_PQC_REQUIRED=YES refuses X25519" 1 -- env AGE_PQC_REQUIRED=YES "$B/age-1.4.0" -r "$X" -o /dev/null plain.yaml
case_ "age 1.4.0 refuses one file to X25519 + PQ" 1 -- "$B/age-1.4.0" -r "$X" -r "$PQ" -o /dev/null plain.yaml
case_ "age 1.4.0 decrypts an X25519 file with a warning" 0 -- sh -c "'$B/age-1.4.0' -d -i x.key m.x.age >/dev/null"
case_ "age 1.3.1 decrypts a PQ file from 1.4.0" 0 -- sh -c "'$B/age-1.4.0' -r '$PQ' -o m.pq.age plain.yaml && '$B/age-1.3.1' -d -i pq.key m.pq.age >/dev/null"

# --- sops 3.13.3 (latest, links age 1.3.1) ---------------------------------
case_ "sops 3.13.3 encrypts to a PQ recipient" 0 -- sh -c "'$B/sops-3.13.3' encrypt --age '$PQ' plain.yaml > pq.sops.yaml"
case_ "sops 3.13.3 decrypts it with the PQ identity" 0 -- sh -c "SOPS_AGE_KEY_FILE=pq.key '$B/sops-3.13.3' decrypt pq.sops.yaml >/dev/null"
case_ "sops 3.13.3 encrypts to X25519 with no warning (stderr shown)" 0 -- sh -c "'$B/sops-3.13.3' encrypt --age '$X' plain.yaml 2>&1 >x.sops.yaml"
case_ "sops 3.13.3 accepts X25519 + PQ in one file (mixed)" 0 -- sh -c "'$B/sops-3.13.3' encrypt --age '$X,$PQ' plain.yaml > mixed.sops.yaml"
case_ "inventory reads the mixed file" 0 -- python3 "$ROOT/scripts/01-inventory.py" "$WORK"
# Inventory self-test: every sops store format and an SSH recipient, with the verdict each must get.
mkdir -p fmt && ssh-keygen -q -t ed25519 -N '' -C demo -f ssh.key
printf '[db]\npassword = hunter2\n' > fmt/a.ini
printf 'TOKEN=abc\n' > fmt/a.env
printf '{"token": "abc"}\n' > fmt/a.json
head -c 200 /dev/urandom > fmt/a.bin
cp plain.yaml fmt/ssh.yaml
for f in a.ini a.env; do "$B/sops-3.13.3" encrypt -i --age "$X,$PQ" fmt/$f; done
for f in a.json a.bin; do "$B/sops-3.13.3" encrypt -i --age "$PQ" fmt/$f; done
"$B/sops-3.13.3" encrypt -i --age "$(cat ssh.key.pub)" fmt/ssh.yaml
cp plain.yaml fmt/not-encrypted.yaml
case_ "inventory classifies every store format" 0 -- sh -c "python3 '$ROOT/scripts/01-inventory.py' fmt --json | python3 -c '
import json, sys
got = {k: v[\"verdict\"] for k, v in json.load(sys.stdin)[\"files\"].items()}
want = {\"a.ini\": \"MIXED\", \"a.env\": \"MIXED\", \"a.json\": \"PQ-ONLY\", \"a.bin\": \"PQ-ONLY\", \"ssh.yaml\": \"CLASSIC\"}
print(got)
sys.exit(0 if got == want else 1)'"
case_ "sops 3.13.3 rotate --rm-age drops X25519 in one step" 0 -- sh -c "mkdir -p rm && cp mixed.sops.yaml rm/m.yaml && SOPS_AGE_KEY_FILE=pq.key '$B/sops-3.13.3' rotate -i --rm-age '$X' rm/m.yaml && python3 '$ROOT/scripts/01-inventory.py' rm --strict"
case_ "sops 3.13.3 reads a key file with X25519 + PQ identities" 0 -- sh -c "SOPS_AGE_KEY_FILE=both.key '$B/sops-3.13.3' decrypt x.sops.yaml >/dev/null"
case_ "sops 3.13.3 reads SOPS_AGE_KEY with both identities" 0 -- sh -c "SOPS_AGE_KEY=\"\$(cat both.key)\" '$B/sops-3.13.3' decrypt pq.sops.yaml >/dev/null"

# --- sops 3.12.1 (2026-02-22, first release with native PQ support) --------
case_ "sops 3.12.1 encrypts to a PQ recipient" 0 -- sh -c "'$B/sops-3.12.1' encrypt --age '$PQ' plain.yaml > pq3121.sops.yaml"
case_ "sops 3.12.1 decrypts a PQ file from sops 3.13.3" 0 -- sh -c "SOPS_AGE_KEY_FILE=pq.key '$B/sops-3.12.1' decrypt pq.sops.yaml >/dev/null"

# --- sops 3.11.0 (2025-09-28, links age 1.2.1) -----------------------------
case_ "sops 3.11.0 cannot encrypt to a PQ recipient (no plugin)" nonzero -- sh -c "'$B/sops-3.11.0' encrypt --age '$PQ' plain.yaml >/dev/null"
case_ "sops 3.11.0 cannot decrypt a PQ file with the native identity" nonzero -- sh -c "SOPS_AGE_KEY_FILE=pq.key '$B/sops-3.11.0' decrypt pq.sops.yaml >/dev/null"
case_ "sops 3.11.0 decrypts the mixed file with the X25519 identity" 0 -- sh -c "SOPS_AGE_KEY_FILE=x.key '$B/sops-3.11.0' decrypt mixed.sops.yaml >/dev/null"
case_ "sops 3.11.0 edits a value in the mixed file" 0 -- sh -c "cp mixed.sops.yaml m311.yaml && SOPS_AGE_KEY_FILE=x.key '$B/sops-3.11.0' set m311.yaml '[\"session_secret\"]' '\"changed\"' && SOPS_AGE_KEY_FILE=pq.key '$B/sops-3.13.3' decrypt --extract '[\"session_secret\"]' m311.yaml"
case_ "sops 3.11.0 rotates the data key of the mixed file" nonzero -- sh -c "cp mixed.sops.yaml r311.yaml && SOPS_AGE_KEY_FILE=x.key '$B/sops-3.11.0' rotate -i r311.yaml"
case_ "sops 3.11.0 fails on an X25519 file once the key file also holds a PQ identity" nonzero -- sh -c "SOPS_AGE_KEY_FILE=both.key '$B/sops-3.11.0' decrypt x.sops.yaml >/dev/null"
case_ "sops 3.11.0 fails the same way when SOPS_AGE_KEY holds both identities" nonzero -- sh -c "SOPS_AGE_KEY=\"\$(cat both.key)\" '$B/sops-3.11.0' decrypt x.sops.yaml >/dev/null"
case_ "sops 3.11.0 + age-plugin-pq still cannot read the native PQ identity" nonzero -- sh -c "PATH=$WORK/plugin-bin:\$PATH SOPS_AGE_KEY_FILE=pq.key '$B/sops-3.11.0' decrypt pq.sops.yaml >/dev/null"
case_ "sops 3.11.0 + age-plugin-pq encrypts to a PQ recipient" 0 -- sh -c "PATH=$WORK/plugin-bin:\$PATH '$B/sops-3.11.0' encrypt --age '$PQ' plain.yaml > pq311.sops.yaml"
case_ "sops 3.11.0 + plugin identity decrypts a file from sops 3.13.3" 0 -- sh -c "PATH=$WORK/plugin-bin:\$PATH SOPS_AGE_KEY_FILE=pq-plugin.key '$B/sops-3.11.0' decrypt pq.sops.yaml >/dev/null"
case_ "sops 3.13.3 decrypts the file sops 3.11.0 + plugin wrote" 0 -- sh -c "SOPS_AGE_KEY_FILE=pq.key '$B/sops-3.13.3' decrypt pq311.sops.yaml >/dev/null"

echo
echo "$pass as expected, $surprise surprises -> $OUT"
[ "$surprise" = 0 ]
