# USB qualification: backends, profiles, AT port, USB audio

What was run for the USB work (core, built-in USB/IP server, AT engine,
UAC1 audio, packaging), and at which level. Three kinds of evidence are
kept apart:

- **unit**: `make check` binaries, with a fake USB backend or a fake modem;
- **protocol**: the USB/IP wire protocol over real sockets, with no kernel
  driver (`usbip_engine_test`, `usbip_server_test`);
- **real driver**: Linux kernel drivers and stock tools on the other side
  (`vhci_hcd`, `usbip`, `cdc_mbim`, `cdc_acm`, `snd-usb-audio`,
  `raw_gadget` + `dummy_hcd`, `mbimcli`, ModemManager, `aplay`/`arecord`).

## Lab

- Linux: Ubuntu 24.04.5 arm64 VM (Lima), kernel 6.8.0, usbip-utils 2.0,
  ModemManager 1.23.4, mbimcli 1.31.2, alsa-utils 1.2.9. `dummy_hcd` is
  built out of tree (Ubuntu does not ship it).
- macOS 26.6 host for the native server; the VM reaches it through Lima's
  host forwarding.
- No gNB, 5GC or IMS core. Everything that needs the network (registration,
  data, SMS end to end, calls) is covered by unit and integration tests
  only; see [ims-qualification.md](ims-qualification.md) and
  [voice-qualification.md](voice-qualification.md) for the lab procedures.

## Scenarios

| # | Scenario | Level | Result |
|---|---|---|---|
| 1 | Raw Gadget, historical profile | real driver | `dummy_hcd` + `raw_gadget`: enumerates 2c7c:0800, `cdc_mbim` and `cdc_acm` bind, MBIM device caps, AT replies. Descriptors byte-identical to cc12dbe (unit: `usb_descriptors_test` golden). |
| 2 | USB/IP, server and client in one Linux VM | real driver | `vhci_hcd` attach over 127.0.0.1; MBIM, AT, detach / re-attach, busy import refused, server restart. |
| 3 | USB/IP between two Linux hosts | real driver, **partial** | Server in a network namespace on 10.99.0.1, client in the root namespace over a veth link: list, attach, MBIM, AT, 5 s capture in 5.03 s. Two network stacks, one kernel: two separate machines were not available. The default loopback listen is not reachable from the other namespace. |
| 4 | Native macOS server, Linux client | real driver | `mbim-acm-audio` served from macOS: the 7 interfaces bind (`cdc_mbim`, `cdc_acm`, `snd-usb-audio`), AT and MBIM work, full-duplex audio 10 s in 10.03 s. Isochronous gate: 1000 packets/s each way. |
| 5 | Enumeration and drivers | real driver | `cdc_mbim` on 0-1, `cdc_acm` on 2-3, `snd-usb-audio` on 4-6 (`/proc/asound`: 8000 Hz S16_LE mono, OUT adaptive, IN async, 1 ms). Raw Gadget with `mbim-acm-audio` is refused at startup. |
| 6 | MBIM data, SMS, voice | unit | No network in the lab. `mbim_*`, `ims_*`, `mbim_core_queues_test` (MT SMS stored once, even when no MBIM host reads; held in the bridge while the store is full; no announcement of a message deleted meanwhile), `ims_call_flow_test` (call audio through the socket and through the USB PCM bridge). MBIM control over the real drivers: scenarios 1-4. |
| 7 | AT commands, AT/MBIM consistency | unit + real driver | `at_engine_test` (fake modem: registration, PDP, SMS PDU/text, calls, URCs, threads). Over `cdc_acm` with both backends: identity, SIM, CFUN and MBIM radio state agree both ways, contexts, SMS store, unknown commands ERROR, 55 reply sizes around 512/1024 bytes (ZLP), session reset on re-attach. ModemManager probes the port once and uses it (`ttyACM0 (at)`), and initializes the modem with its SIM (MBIM `PIN`/`PIN_LIST`): `disabled` then `enabled` (registration idle, no gNB); without a SIM, `sim-missing` as MBIM `SimNotInserted` and `+CPIN` say. Registration is 5GS only on AT: `+C5GREG`, `+COPS` AcT 11; `+CREG`/`+CGREG`/`+CEREG` 0. MBIM keeps the historical LTE data class (decision: RouterOS compatibility). The glue to the network actions (`+CGACT`, `+CMGS`, `+CMTI` on MT SMS, `ATD`/`ATA`/`+CLCC` on real calls) is wired but has not run against the real engine: no network. |
| 8 | Bidirectional USB audio | real driver + unit | `aplay` and `arecord` alone and together at real-time rate, five open/close cycles, detach while streaming, re-attach. Samples: `tools/usb-qual/uac_loop_dev` loops the uplink back through the product's UAC threads and PCM bridge; a 10 s pseudo-random stream comes back bit-exact (79840/80000, one contiguous run, fixed delay; the last 20 ms are cleared when the host stops), Linux and macOS servers. Call path (unit, `ims_call_flow_test`): host samples reach RTP as exactly their A-law (40/40 frames, contiguous), network A-law reaches the host exactly (37-39/40, one phase, the rest is jitter-buffer start-up/PLC); socket → USB → socket switches mid-call. |
| 9 | Reset, disconnect, reconnect, URB cancellation | protocol + real driver | `usbip_engine_test` (UNLINK races, limits, stress), `usbip_server_test`; real: 66 UNLINKs from the host drivers, detach during MBIM/AT/iso traffic, reconnect, server restart. |
| 10 | Restart and automatic attach | real driver | Debian package: `virtuallte-attach@` loads `vhci_hcd` and attaches on start, again after SIGKILL + restart, detaches before the server stops (journal order), on stop and restart; `virtuallte-gadget@` loads `raw_gadget`/`dummy_hcd` only for a Raw Gadget instance; a USB/IP instance loads no USB module. |
| 11 | Several instances | real driver | Two USB/IP instances (ports 3240, 3241, distinct IMSIs) and one Raw Gadget instance at once under systemd. Stopping, restarting or crashing one never detaches the other, nor a device attached by hand (exact URL match, also checked with a fake `usbip port` listing busids 1-1 and 1-10). |
| 12 | Cuttlefish MBIM voice and PCM contract | unit | `voice_audio.*`, `mbim_voice.*` and their tests are unchanged since cc12dbe; `voice_audio_test`, `mbim_voice_test`, `ims_call_flow_test` (socket client) pass. A connected socket client always takes the call audio over USB. |

Stability of the wall-clock paced call test: 30 plain runs, 10 under
ASan + LSan + UBSan and 10 under TSan, all passing.

Builds and sanitizers: `make check` on macOS and Linux;
on Linux, the 35 test binaries again under ASan + LSan + UBSan
(`-fno-sanitize-recover`, leak detection on) and under TSan, all passing.
The whole binary ran under TSan during USB/IP attach, MBIM, AT and audio
traffic with no report. The Debian package builds with `dpkg-buildpackage`
(its `make test` passes) and installs on Ubuntu 24.04.

Scenarios 2, 4 (gate) and 9 were measured when the USB/IP server was
written; the transport (`usb_dev.c`, `usbip_*.c`, `usb_usbip.c`,
`usb_raw_gadget.c`) has not changed since, and scenarios 2, 4, 8, 10 and 11
were run again at the final revision.

## Known limits and open points

- External validations pending: MikroTik RouterOS (both compositions; the
  `mbim-acm` descriptors and the MBIM data classes are the historical ones),
  Open5GS/Kamailio (registration, data, SMS and calls end to end, AT network
  commands), Cuttlefish (voice contract with the real frontend).
- Incoming SMS: the IMS side sends RP-ACK before the message reaches the
  store (unchanged). A full store now holds messages in the bridge queue
  (16); beyond that they are dropped after being acknowledged. Answering
  RP-ERROR "memory capacity exceeded" would be an IMS change, not done.
- ModemManager logs "MBIM error: Busy" while it probes QMI over MBIM; it then
  concludes the device is not QMI capable, as it should.
- Basic-connect CIDs without a handler (SIGNAL_STATE, HOME_PROVIDER,
  PREFERRED_PROVIDERS, VISIBLE_PROVIDERS, PACKET_STATISTICS, ...) still answer
  SUCCESS with an empty buffer, as at cc12dbe. They do not stop ModemManager's
  initialization; a registered modem will query some of them: to check in the
  Open5GS validation.
- AT registration: `+CREG` and `+CGREG` report 0 like `+CEREG` (no CS or GPRS
  registration in a 5GS-only UE). A host that polls only `+CREG` sees the
  modem unregistered; mirroring the 5GS status there again is a one-function
  change (`reg_stat` in `src/at/at_engine.c`).
- The AT port answers `+CSQ: 99,99` (no signal is modelled) and `ERROR` to
  `+QENG` and `+QCAINFO`, which the old stub faked.
- USB/IP has no authentication: listen on loopback (the default) or on a
  trusted network only.

## Re-running

```sh
make check                                    # unit + protocol, any OS
make usb-qual                                 # isochronous gate tools
# [usb] backend=usbip, profile=mbim-acm-audio
./virtuallte --config ue1.conf
sudo modprobe vhci-hcd snd-usb-audio          # on the Linux client
sudo usbip attach -r <server> -b 1-1
mbimcli -d /dev/cdc-wdm0 -p --query-device-caps
arecord -D hw:<card>,0 -f S16_LE -r 8000 -c 1 -d 10 cap.wav
```
