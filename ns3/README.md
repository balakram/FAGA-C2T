# FAGA-C2T ns-3 simulation (Phase 3 and Phase 4 under LA capacity, loss and churn)

New for the second revision (December 2026). Answers Reviewer 2, comment 5:
FAGA-C2T against the simpler baseline (per-member unicast key delivery) under
fixed LA capacity, packet loss and churn, counting broadcast, fragmentation,
retries and acknowledgements.

* `faga-sim.cc` -- the simulation (ns-3.41). Real UDP/IPv6 packets with the
  protocol's exact sizes; Wi-Fi 802.11n or IEEE 802.15.4 + 6LoWPAN; the LA and
  each device are FIFO servers whose service times come from the measurements
  of the real testbed (`params.json`). Protocol rules and simulation
  assumptions are listed at the top of the file.
* `make_params.py` -- builds `params.json` from the ESP32 serial log and the
  LA log of the Wi-Fi experiment (`../faga_lan`).
* `run_experiments.py` -- E1 start-up burst, E2 churn + loss on Wi-Fi,
  E3 802.15.4, E4 sensitivity to a 10x slower LA; 10 runs each.
* `aggregate.py` -- mean and 95 % confidence interval per configuration;
  writes `results/tables/E*.csv` and `.md`. It warns if `params.json` was not
  built from measurements.

```
sudo apt install libns3-dev g++      # Ubuntu 24.04 / WSL2
./build.sh
python3 make_params.py esp32_lan_log.txt la_log.csv
python3 run_experiments.py
python3 aggregate.py
```
Seed 20261206, runs 1..10 (`RngSeedManager`). Results are deterministic for a
given ns-3 version, parameters and run number.
