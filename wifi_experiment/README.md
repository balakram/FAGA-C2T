# FAGA-C2T over Wi-Fi: ESP32 device + Python LA (networked experiment)

New experiment for the second revision (written December 2026). The ESP32 runs
the device side of the revised protocol (Phase 3 and Phase 4) over UDP against
a local authority (LA) in Python on a laptop on the same Wi-Fi. It measures:

* device and LA processing times, and end-to-end authentication latency over Wi-Fi;
* group-key epochs for k = 1, 5, 10, 18 members (the largest k whose frame fits
  one 1500-byte datagram); the k-1 other members are simulated by the LA;
* message sizes on the wire (Wireshark).

Every run is checked: the LA must accept, the device must verify the LA, the
LA must verify every ACK, and the device's group key must equal the LA's.
Harness messages (clock sync, verdict, start/end of a group-key run) are not
part of the protocol and are labelled as such everywhere.

## Folders

| Folder | Contents |
|---|---|
| `la/` | `faga.py` (crypto + wire format, same as the reference implementation), `provision.py` (Phases 1-2), `la_server.py` (LA), `negative_test.py` (attacks over the network) |
| `esp32_lan/` | ESP-IDF v5.3 project (device side) |
| `wireshark/` | `faga_c2t.lua` (dissector), `pcap_analyse.py` (sizes and timings from a capture) |
| `host_test/` | builds the same device code on Linux, to test it against the LA without an ESP32 |
| `parse_log.py` | turns the ESP32 serial log into a table (refuses if any CHECK failed) |

## Steps (Windows laptop + ESP32)

1. **Python** (once): `pip install cryptography dpkt`
2. **Keys**: `cd la` then `python provision.py`. This writes `la_state.json`
   and `..\esp32_lan\main\device_keys.h`. Run it again only if you want new
   keys, and then rebuild the firmware.
3. **Laptop IP**: `ipconfig` -> "Wireless LAN adapter Wi-Fi" -> IPv4 Address.
   The ESP32 needs a 2.4 GHz network.
4. **Start the LA**: `python la_server.py`. If Windows Firewall asks, allow
   Python on *private* networks (UDP port 50000).
5. **Wireshark**: copy `wireshark\faga_c2t.lua` into the Personal Lua Plugins
   folder (Help > About Wireshark > Folders), restart Wireshark, start a capture
   on the Wi-Fi interface with display filter `udp.port == 50000`.
6. **ESP32** (ESP-IDF 5.3 CMD, in `esp32_lan`):
   ```
   idf.py set-target esp32
   idf.py menuconfig      (FAGA-C2T experiment: Wi-Fi name, password, laptop IP)
   idf.py build flash monitor
   ```
   Wait for `INFO,done,ok` (about 1-2 minutes), copy the whole monitor output
   into `esp32_lan_log.txt`, stop the capture and save it as `faga_capture.pcapng`.
7. **Negative tests** (LA still running, in a second terminal):
   `python negative_test.py --la 127.0.0.1`
8. **Results**:
   ```
   python parse_log.py esp32_lan_log.txt
   python wireshark\pcap_analyse.py faga_capture.pcapng
   ```
   Keep `esp32_lan_log.txt`, `la\la_log.csv` and `faga_capture.pcapng`: they are
   the raw data for the paper and the repository.

Do not put your Wi-Fi password in the repository: `sdkconfig` holds it, so do
not upload `esp32_lan/sdkconfig`.

## Test without an ESP32 (Linux)

```
cd la && python3 provision.py && python3 la_server.py &
cd ../host_test && make && ./faga_host 127.0.0.1 50000
```
The host numbers measure a PC, not the ESP32; they are only a functional test.
