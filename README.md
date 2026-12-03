# sops-age-post-quantum

```bash
scripts/00-install.sh                       # age 1.3.1 + 1.4.0, sops 3.11.0, 3.12.1 + 3.13.3 into ./bin, checksums verified
python3 scripts/01-inventory.py /path/to/your/repo --history   # which SOPS files are wrapped to non-PQ keys, now and in git history
scripts/02-compat.sh                        # 27 cases: what works and what breaks with age1pq1 keys
python3 scripts/03-bench.py --reps 30       # size and time, X25519 vs ML-KEM-768 hybrid, 1 to 50 recipients
python3 scripts/05-summarise.py             # results/bench.md
scripts/04-rotate-demo.sh                   # the migration runbook on a throwaway git repo, with rollback
```

Linux on amd64 or arm64, Python 3 (standard library only), git, curl. Nothing touches your own keys: every script sets `HOME` to a directory under `.work/` and unsets the `SOPS_AGE_*` variables.

age v1.4.0 (2026-12-01) makes post-quantum keys the default and warns on every use of X25519 and SSH keys. This repo checks what that means for a repository of SOPS files. The companion post: [age 1.4 went post-quantum: what it means for your SOPS secrets](https://devops-daily.com/posts/age-1-4-post-quantum-sops-secrets).

## The claim

1. SOPS 3.12.1 and later (3.12.0 was tagged but its release failed) already encrypt and decrypt to `age1pq1` recipients; older SOPS fails, and fails on X25519 files too once its key file holds a PQ identity. *Wrong if* any case in `02-compat.sh` gets a different exit code.
2. `sops updatekeys` re-wraps the existing data key, so removing X25519 recipients without `sops rotate` leaves the current file's data key wrapped to X25519 in git history. *Wrong if* the two hashes in step 3 of `04-rotate-demo.sh` differ.
3. Post-quantum recipients cost space, not time, at the recipient counts most repos use. *Wrong if* the 1 to 5 recipient timings differ by more than the run-to-run spread.

## What each script does

| Script | What it records |
| --- | --- |
| `scripts/00-install.sh` | Downloads the five binaries and `age-plugin-pq`, checks sops against its release checksums file and age against pinned SHA-256 hashes (age publishes transparency-log proofs, not a checksums file). |
| `scripts/01-inventory.py` | Finds SOPS files (YAML, JSON, dotenv, INI, binary) and reads the stanza type inside every `enc` block, so it reports what the ciphertext is actually wrapped to, not what `.sops.yaml` says. `--history` reads every blob of every SOPS file in git history and flags old versions that share ciphertext with HEAD (same data key). `--strict` exits 1 on any non-PQ file, for CI. Never decrypts. |
| `scripts/02-compat.sh` | age 1.4.0 CLI behaviour (warning, `AGE_PQC_REQUIRED=YES`, mixed recipients), sops 3.13.3 and 3.12.1 vs 3.11.0, with and without `age-plugin-pq`, and an inventory self-test on every store format. Each case states the exit code it expects. `results/compat.txt` |
| `scripts/03-bench.py` | File sizes and wall-clock time of whole `sops` runs, X25519 and PQ interleaved, 30 timed runs per cell. `results/bench.json` (raw samples, stamped) |
| `scripts/04-rotate-demo.sh` | Add PQ recipients, switch CI, drop X25519, rotate the data key, check history, roll back, roll forward. Uses the old X25519 private key as the stand-in for a future attacker. `results/rotate-demo.txt` |
| `scripts/05-summarise.py` | `results/bench.md` from `bench.json`. |
| `examples/github-actions-sops.yml` | A CI job with a pinned sops, the `--strict` check, and the PQ identity in `SOPS_AGE_KEY`. |

## Results (Raspberry Pi 4, sops 3.13.3, age 1.4.0)

SOPS file with 20 values, YAML:

| recipients | X25519 file | PQ file | PQ / X25519 |
|---:|---:|---:|---:|
| 1 | 4,638 B | 8,882 B | 1.9x |
| 5 | 6,918 B | 28,138 B | 4.1x |
| 20 | 15,468 B | 100,348 B | 6.5x |
| 50 | 32,568 B | 244,768 B | 7.5x |

Each PQ recipient adds about 4.8 KB to every SOPS file (a 1,959-character public key plus a ~1.6 KB armored age header), against about 0.6 KB for X25519. Time: a `sops` run takes 54 to 76 ms at 1 to 5 recipients, 41 ms of it process start-up. PQ adds 1 to 3 ms at 1 recipient and to decrypt at 5, 10 ms to encrypt at 5, 30 ms to encrypt at 20 and 72 ms at 50. Full tables in [results/bench.md](results/bench.md).

Compatibility, from [results/compat.txt](results/compat.txt):

| | sops 3.13.3 | sops 3.11.0 | sops 3.11.0 + age-plugin-pq |
| --- | --- | --- | --- |
| encrypt to `age1pq1...` | yes | no | yes |
| decrypt with `AGE-SECRET-KEY-PQ-1...` | yes | no | needs the converted `AGE-PLUGIN-PQ-1...` identity |
| decrypt an X25519 file when the key file also holds a PQ identity | yes | **no** | - |
| X25519 + PQ recipients on one file | accepted, no warning | can decrypt and `set`, cannot `rotate` | - |
| warns on X25519 | no | no | - |

## Limits

- Timings are from one Raspberry Pi 4. Absolute numbers will be lower on a laptop or CI runner; the ratios are the point.
- No Kubernetes controller was run. Flux, ksops, terraform-provider-sops and sops-nix versions are read from their `go.mod` files, not tested.
- The history check in `01-inventory.py` can prove that an old version shares a data key with HEAD (identical ciphertext), but a zero is weaker: a version in which every value changed shares no ciphertext even under the same data key. `sops edit` and `sops set` keep the ciphertext of the values they did not touch, so in practice the check catches the common case.
- Re-encrypting does not reach copies that already exist: clones, forks, CI caches, backups. Only changing the secret values does.

MIT licensed.
