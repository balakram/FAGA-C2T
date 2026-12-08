# FAGA-C2T revised protocol — ESP32 benchmark firmware

New firmware written in December 2026 for the second revision of the
manuscript. It measures the **revised** protocol on an ESP32. It is **not** the
firmware of the earlier SD→LA→PCS flow, which could not be recovered.

## What it measures (device side, 50 timed runs each after 3 warm-up runs)

| Output name | Meaning |
|---|---|
| `T_mo_scalar_mult_base_point` | P-256 scalar multiplication k·G |
| `T_mo_scalar_mult_arbitrary_point` | P-256 scalar multiplication k·P |
| `double_scalar_mult_sG_plus_cQ` | s·G + c·Q (core of Schnorr verification) |
| `point_decompress_and_validate` | SEC1 compressed point → validated point |
| `T_h_SHA256_one_block` | domain-separated SHA-256 of a one-block input |
| `HMAC_SHA256_short` | HMAC-SHA-256 of a short input |
| `HKDF_SHA256_L128` | HKDF-SHA-256 with 128 output bytes (K_m, K_s, K_w, K_a) |
| `Schnorr_sign` / `Schnorr_verify` | signature as specified in Sec. 3.2 |
| `T_e_AES256GCM_encrypt_32B` / `T_d_...decrypt_32B` | AES-256-GCM of a 32-byte seed |
| `Phase3_device_create_M1` | device creates M1 (a, E_D, N_D, T_1) |
| `Phase3_device_process_M2_create_M3` | device validates E_F, computes DH, sid, HKDF, verifies σ_F and τ_F, signs σ_D, computes τ_D |
| `Phase3_device_total` | sum of the two (complete device side of Phase 3) |
| `Phase4_member_epoch_k10_incl_ACK` | member processing of one broadcast epoch, k = 10 (MH, AES-GCM decrypt, HKDF, H(GKD), ACK MAC) |

The LA side runs on the same chip **untimed**, only to produce valid inputs.
Every run is checked: signatures must verify, both sides must derive identical
keys, and tampered signatures/ciphertexts must be rejected (`CHECK,...,PASS`).

Not measured: energy (needs a power meter), Raspberry Pi LA timings, network latency.

## Build and run (ESP-IDF v5.x)

```
cd esp32_bench
idf.py set-target esp32
idf.py build
idf.py -p <PORT> flash monitor        # e.g. COM5 on Windows, /dev/ttyUSB0 on Linux
```

Wait until the line `INFO,done,ok` appears (about 1–3 minutes), then copy the
whole monitor output into `esp32_log.txt` (or use `idf.py -p <PORT> monitor | tee esp32_log.txt`).
Also record the memory footprint:

```
idf.py size > esp32_size.txt
```

Turn the log into tables:

```
python3 parse_log.py esp32_log.txt
```

## Configuration recorded in the log

ESP-IDF version, chip model and revision, CPU frequency (240 MHz via
`sdkconfig.defaults`), and whether the mbedTLS hardware MPI / SHA / AES
accelerators were enabled. P-256 arithmetic itself is done in software by
mbedTLS on the ESP32 (the original ESP32 has no ECC accelerator).
