# FAGA-C2T — artefacts for the manuscript

Supplementary artefacts for:

> B. Tudu, S. Mohanty, J. S. Chaitanya Kare, M. Pradhan,
> "FAGA-C2T: Fog-Assisted Device Authentication and Group Key Management for
> Cloud-Enrolled IoT Devices", submitted to *Wireless Networks* (Springer).

## Which protocol version each artefact belongs to

| Folder | Protocol version | Used for (manuscript) |
|---|---|---|
| `reference_implementation/` | **Revised protocol** (second revision) | Correctness (Sec. 5.1), operation counts (Table 10), message sizes (Table 11), test vectors (Appendix A) |
| `formal/` | **Revised protocol** (Phases 3–4; models predate the second revision, see Sec. 5.4) | Verifpal results (Table 7) |
| `formal/unexecuted_models/` | Revised protocol | ProVerif/Tamarin models, **not executed**; no results are claimed |
| `esp32_bench/` | **Revised protocol** | ESP32 measurements (Sec. 6.4, Table 13) |
| `wifi_experiment/` | **Revised protocol** | Wi-Fi measurements with Wireshark capture (Sec. 6.5, Table 14) |
| `ns3/` | **Revised protocol** | ns-3 simulation of LA capacity, loss and churn (Sec. 6.6, Table 15) |

All artefacts belong to the revised protocol. Results of the earlier,
cloud-assisted flow were removed from the manuscript because their artefacts
could not be recovered or reproduced.

## Reference implementation

Requirements: Python 3, `cryptography` (tested with 50.0.1).

```
pip install cryptography
python3 reference_implementation/faga_c2t_ref.py
```

The script runs Phases 1–5 for three devices, asserts every correctness
equality, prints operation counts, message sizes, deterministic test vectors
(seed 20261013) and the results of 14 negative tests, and ends with
`ALL CORRECTNESS ASSERTIONS PASSED`. The expected output is in
`reference_implementation/ref_output.txt`. This is a reference specification,
not constant-time code; do not use it in production.

## Verifpal models

Verifpal 1.6.6 (built from source). Run, for example:

```
verifpal verify formal/faga_c2t_v2.vp
verifpal verify formal/faga_c2t_v2.vp --sessions 3
```

Run each model with `verifpal verify <model>.vp`; the results are summarised in Table 7 of the manuscript.

## ESP32 benchmark

ESP-IDF v5.3.1 project using the bundled mbedTLS (P-256, SHA-256, HMAC,
AES-256-GCM). Build and run from the ESP-IDF command prompt:

```
cd esp32_bench
idf.py set-target esp32
idf.py build flash monitor
```

Each benchmark runs 3 untimed warm-up runs and 50 timed runs and checks every
result (`CHECK` lines must all be `PASS`). `esp32_log.txt` is the complete
serial log used for Table 13 (ESP32-D0WD-V3 rev 3.1, 240 MHz). To regenerate
the table:

```
python3 esp32_bench/parse_log.py esp32_bench/esp32_log.txt
```

## Wi-Fi experiment

ESP32 (device side, ESP-IDF v5.3) and Python LA over UDP, with a Wireshark
dissector and capture analysis. Run instructions: `wifi_experiment/README.md`.
Data used for Table 14:

* `wifi_experiment/data/esp32_lan_log.txt` -- complete ESP32 serial log
  (Wi-Fi network name and password removed);
* `wifi_experiment/data/faga_capture_udp50000.pcap` -- the Wireshark capture,
  reduced to the experiment's packets (UDP port 50000).

```
python3 wifi_experiment/parse_log.py wifi_experiment/data/esp32_lan_log.txt
python3 wifi_experiment/wireshark/pcap_analyse.py wifi_experiment/data/faga_capture_udp50000.pcap
```

## ns-3 simulation

`ns3/faga-sim.cc` (ns-3.41) with the parameters measured above
(`ns3/params.json`), the runner, the aggregation script, all raw per-run
results (`ns3/results/E1..E4/`) and the aggregated tables
(`ns3/results/tables/`). See `ns3/README.md`.

## Licence

To be chosen by the authors (e.g. MIT for code, CC BY 4.0 for data).
