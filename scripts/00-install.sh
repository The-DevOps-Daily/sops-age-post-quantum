#!/usr/bin/env bash
# Download the exact age and sops binaries the other scripts use into ./bin,
# and check each against the checksums file published with its release.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bin/dl
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "unsupported arch $(uname -m)" >&2; exit 1 ;;
esac

# sops: 3.11.0 (last release before PQ support), 3.12.1 (first with it) and
# 3.13.3 (latest, 2026-07-23)
for v in 3.11.0 3.12.1 3.13.3; do
  out=bin/sops-$v
  [ -x "$out" ] && continue
  base=https://github.com/getsops/sops/releases/download/v$v
  f=sops-v$v.linux.$arch
  curl -fsSL -o bin/dl/$f "$base/$f"
  curl -fsSL -o bin/dl/sops-v$v.checksums.txt "$base/sops-v$v.checksums.txt"
  (cd bin/dl && grep " $f\$" sops-v$v.checksums.txt | sha256sum -c -)
  install -m 0755 bin/dl/$f "$out"
done

# age: 1.3.1 (what sops links today) and 1.4.0 (PQ by default, 2026-12-01).
# age publishes transparency-log .proof files instead of a checksums file, so the
# tarball hashes are pinned here (taken from the GitHub release on 2026-12-03).
declare -A AGE_SHA=(
  [1.3.1-arm64]=c6878a324421b69e3e20b00ba17c04bc5c6dab0030cfe55bf8f68fa8d9e9093a
  [1.3.1-amd64]=bdc69c09cbdd6cf8b1f333d372a1f58247b3a33146406333e30c0f26e8f51377
  [1.4.0-arm64]=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436
  [1.4.0-amd64]=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd
)
for v in 1.3.1 1.4.0; do
  [ -x bin/age-$v ] && continue
  f=age-v$v-linux-$arch.tar.gz
  curl -fsSL -o bin/dl/$f "https://github.com/FiloSottile/age/releases/download/v$v/$f"
  echo "${AGE_SHA[$v-$arch]}  bin/dl/$f" | sha256sum -c -
  mkdir -p bin/dl/age-$v
  tar -xzf bin/dl/$f -C bin/dl/age-$v --strip-components=1
  install -m 0755 bin/dl/age-$v/age bin/age-$v
  install -m 0755 bin/dl/age-$v/age-keygen bin/age-keygen-$v
  [ -f bin/dl/age-$v/age-plugin-pq ] && install -m 0755 bin/dl/age-$v/age-plugin-pq bin/age-plugin-pq-$v
done
rm -rf bin/dl
for b in bin/*; do printf '%-28s %s\n' "$b" "$("$b" --version 2>&1 | head -1)"; done
