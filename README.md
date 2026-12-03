# sops-age-post-quantum

```bash
scripts/00-install.sh                       # age 1.3.1 + 1.4.0, sops 3.11.0, 3.12.1 + 3.13.3 into ./bin, checksums verified
python3 scripts/01-inventory.py /path/to/your/repo --history   # which SOPS files are wrapped to non-PQ keys, now and in git history
scripts/02-compat.sh                        # 30 cases: what works and what breaks with age1pq1 keys
python3 scripts/03-bench.py --reps 30       # size and time, X25519 vs ML-KEM-768 hybrid, 1 to 50 recipients
python3 scripts/05-summarise.py             # results/bench.md
scripts/04-rotate-demo.sh                   # the migration runbook on a throwaway git repo, with rollback
```

Linux on amd64 or arm64, Python 3 (standard library only), git, curl. The scripts keep away from your own keys: each sets `HOME` and `XDG_CONFIG_HOME` to a directory under `.work/` and unsets the `SOPS_AGE_*` variables, and `02-compat.sh` refuses to run if an `age-plugin-pq` is already on `PATH`.

age v1.4.0 (2026-12-01) makes post-quantum keys the default and warns on every use of X25519 and SSH keys. This repo checks what that means for a repository of SOPS files. The companion post: [age 1.4 went post-quantum: moving SOPS secrets to ML-KEM keys, and why updatekeys is not enough](https://devops-daily.com/posts/age-1-4-post-quantum-sops-secrets).

## The claim

1. SOPS 3.12.1 and later (3.12.0 was tagged but its release failed) already encrypt and decrypt to `age1pq1` recipients; older SOPS fails, and fails on X25519 files too once the key file that holds the X25519 key also holds a PQ identity. *Wrong if* any case in `02-compat.sh` gets a different exit code or output. Result: all 30 cases as expected.
2. `sops updatekeys` re-wraps the existing data key, so removing X25519 recipients without `sops rotate` leaves the current file's data key wrapped to X25519 in git history. *Wrong if* the two hashes in step 3 of `04-rotate-demo.sh` differ (the script exits 1). Result: identical; after `sops rotate` they differ.
3. Post-quantum recipients cost space, not time, at the recipient counts most repos use. *Wrong if* the 1 to 5 recipient timings differ by more than the run-to-run spread. Result: **partly wrong.** At 1 recipient the medians differ by 3 ms (encrypt) and 0 ms (decrypt), inside the spread. At 5 recipients, encryption is 9 ms (14%) slower and the interquartile ranges do not overlap. The cost is mostly bytes, not only bytes.

## What each script does

| Script | What it records |
| --- | --- |
| `scripts/00-install.sh` | Downloads the five binaries and `age-plugin-pq`, checks sops against its release checksums file and age against pinned SHA-256 hashes (age publishes transparency-log proofs, not a checksums file). |
| `scripts/01-inventory.py` | Finds SOPS files (YAML, JSON, dotenv, INI, binary) and reads the stanza type inside every `enc` block, so it reports what the ciphertext is actually wrapped to, not what `.sops.yaml` says. Verdicts: `PQ-ONLY`, `MIXED`, `CLASSIC` (X25519, SSH, P-256, PGP, Azure Key Vault RSA), `KMS` (AWS/GCP KMS, Vault transit: not assessed), `GROUPS` (several key groups with a Shamir threshold: not assessed), `UNKNOWN`. `--history` reads every blob of every SOPS file on all refs, merges included, and flags old versions that share ciphertext with the current file (strong evidence of the same data key). `--strict` exits 1 on any file that is not `PQ-ONLY` or could not be read (`--allow-kms` lets `KMS` pass), for CI. Never decrypts. |
| `scripts/02-compat.sh` | age 1.4.0 CLI behaviour (warning, `AGE_PQC_REQUIRED=YES`, mixed recipients), sops 3.13.3 and 3.12.1 vs 3.11.0, with and without `age-plugin-pq`, `sops edit`/`set` keeping the data key, and inventory self-tests (every store format, key groups). Each case states the exit code and an output string it expects. `results/compat.txt` |
| `scripts/03-bench.py` | File sizes and wall-clock time of whole `sops` runs, X25519 and PQ interleaved (order reversed every other round), 30 timed runs per cell after 3 warm-up rounds. `results/bench.json` (raw samples, stamped) |
| `scripts/04-rotate-demo.sh` | Add PQ recipients, switch CI, drop X25519, rotate the data key, check history, roll back, roll forward. Uses the old X25519 private key as the stand-in for a future attacker. Exits 1 if any step does not behave as described. `results/rotate-demo.txt` |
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

Each PQ recipient adds about 4.8 KB to every SOPS file (a 1,959-character public key plus a ~1.6 KB armored age header), against about 0.6 KB for X25519. Time, medians on the Pi: a `sops` run takes 54 to 76 ms at 1 to 5 recipients (`sops --version` alone takes 40 ms). PQ adds 3 ms to encrypt and 0 ms to decrypt at 1 recipient, 9 ms (14%) to encrypt and 3 to 6 ms to decrypt at 5, 30 ms to encrypt at 20 and 69 ms (45%) at 50. Full tables in [results/bench.md](results/bench.md).

Compatibility, from [results/compat.txt](results/compat.txt):

| | sops 3.13.3 | sops 3.11.0 | sops 3.11.0 + age-plugin-pq |
| --- | --- | --- | --- |
| encrypt to `age1pq1...` | yes | no | yes |
| decrypt with `AGE-SECRET-KEY-PQ-1...` | yes | no | needs the converted `AGE-PLUGIN-PQ-1...` identity |
| decrypt an X25519 file when the key file also holds a PQ identity | yes | **no** (yes if another source, e.g. `SOPS_AGE_KEY`, holds the X25519 key) | - |
| X25519 + PQ recipients on one file | accepted, no warning | can decrypt and `set`, cannot `rotate` | - |
| warns on X25519 | no | not tested | - |

## Limits

- Timings are from one Raspberry Pi 4. Other machines will give other numbers.
- No Kubernetes controller was run. Flux, ksops, terraform-provider-sops and sops-nix versions are read from their `go.mod` files, not tested.
- The history check in `01-inventory.py` treats identical ciphertext as strong evidence of a shared data key; it does not verify each version's MAC. A zero is weaker: a version in which every value changed shares no ciphertext even under the same data key. `sops edit` and `sops set` keep the ciphertext of the values they did not touch (tested), so the common case is caught.
- The inventory is scoped to the usual single key group. With several key groups and a Shamir threshold, one stanza unwraps only a share; such files get the verdict `GROUPS` and are left out of the history counts.
- Vault transit wrapping depends on the transit key type (the default is AES-256-GCM, RSA is possible); the inventory reports it as `KMS` without judging it.
- Re-encrypting does not reach copies that already exist: clones, forks, CI caches, backups. Only changing the secret values does.

MIT licensed.
