# Bench summary (stamp b2475524dc8f11cd)

Host: Raspberry Pi 4 Model B Rev 1.1, 4 CPUs, kernel 6.12.115+rpt-rpi-v8. sops 3.13.3, age v1.4.0. 30 timed runs per cell after 3 warm-up rounds, X25519 and PQ interleaved. Fixture: 1114 bytes, 20 values.

## SOPS file size (YAML, 20 values)

| recipients | X25519 file | PQ file | PQ / X25519 | X25519 metadata per recipient | PQ metadata per recipient |
|---:|---:|---:|---:|---:|---:|
| 1 | 4,638 B | 8,882 B | 1.9x | 973 B | 5,217 B |
| 5 | 6,918 B | 28,138 B | 4.1x | 651 B | 4,895 B |
| 20 | 15,468 B | 100,348 B | 6.5x | 590 B | 4,834 B |
| 50 | 32,568 B | 244,768 B | 7.5x | 578 B | 4,822 B |

## Plain age file, one header for all recipients

| recipients | X25519 header | PQ header | PQ header per recipient |
|---:|---:|---:|---:|
| 1 | 168 B | 1,627 B | 1,627 B |
| 5 | 560 B | 7,855 B | 1,571 B |
| 20 | 2,030 B | 31,210 B | 1,560 B |
| 50 | 4,970 B | 77,920 B | 1,558 B |

## Wall-clock time per sops run (ms)

| recipients | operation | X25519 median (p25-p75) | PQ median (p25-p75) | PQ - X25519 median |
|---:|---|---:|---:|---:|
| 1 | encrypt | 60 (59-65) | 61 (60-64) | +1 |
| 1 | decrypt-first | 54 (53-57) | 56 (54-57) | +2 |
| 5 | encrypt | 66 (66-69) | 76 (75-85) | +10 |
| 5 | decrypt-first | 55 (54-59) | 58 (56-59) | +3 |
| 5 | decrypt-last | 63 (61-67) | 65 (63-72) | +2 |
| 20 | encrypt | 98 (95-101) | 128 (126-134) | +30 |
| 20 | decrypt-first | 57 (55-60) | 69 (67-72) | +12 |
| 20 | decrypt-last | 89 (87-91) | 102 (100-106) | +13 |
| 50 | encrypt | 153 (152-157) | 225 (222-229) | +72 |
| 50 | decrypt-first | 60 (59-65) | 89 (87-96) | +28 |
| 50 | decrypt-last | 143 (140-150) | 172 (169-180) | +30 |

Floor: `sops --version` (no crypto) median 41 ms (p25-p75 40-46).
