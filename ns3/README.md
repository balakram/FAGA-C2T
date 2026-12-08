# FAGA-C2T ns-3 simulation (Phase 3 and Phase 4 under LA capacity, loss and churn)

New for the second revision (December 2026); Sec. 6.6 and Table 15 of the
manuscript. Answers Reviewer 2, comment 5: FAGA-C2T against the simpler
baseline (per-member unicast key delivery) under fixed LA capacity, packet loss
and churn, counting broadcast, fragmentation, retries and acknowledgements.

* `faga-sim.cc` -- the simulation (ns-3.41). Real UDP/IPv6 packets with the
  protocol's exact sizes; Wi-Fi 802.11n or IEEE 802.15.4 + 6LoWPAN; the LA and
  each device are FIFO servers whose service times come from the measurements
  of the real testbed (`params.json`). Protocol rules and simulation
  assumptions are listed at the top of the file.
* `params.json` -- the service times used for all results, with their source:
  device times from the ESP32 serial log of the Wi-Fi experiment
  (`../wifi_experiment/data/esp32_lan_log.txt`); LA times for Phase 3 from the
  same log (reported by the LA in each run); LA time per group-key epoch from
  the Wireshark capture (`../wifi_experiment/data/faga_capture_udp50000.pcap`),
  as an upper bound.
* `make_params.py` -- alternative way to build `params.json` from the ESP32 log
  and the LA's own log (`la_log.csv`), for new runs of the Wi-Fi experiment.
* `run_experiments.py` -- E1 start-up burst, E2 churn + loss on Wi-Fi,
  E3 802.15.4, E4 sensitivity to a 10x slower LA; 10 runs each (940 runs).
* `aggregate.py` -- mean and 95 % confidence interval per configuration;
  writes `results/tables/E*.csv` and `.md`. It warns if `params.json` was not
  built from measurements.
* `results/` -- raw per-run event logs and summaries (`E1/`..`E4/`), the
  aggregated tables (`tables/`) and the run log.

To reproduce the results with the included `params.json`:

```
sudo apt install libns3-dev g++      # Ubuntu 24.04 / WSL2 (ns-3.41)
./build.sh
python3 run_experiments.py --params params.json --outdir results_new
python3 aggregate.py --outdir results_new
```

Seed 20261206, runs 1..10 (`RngSeedManager`). Results are deterministic for a
given ns-3 version, parameters and run number.
