# VirtualLTE

VirtualLTE is a **userspace virtual 5G/LTE UE** (User Equipment). It speaks the
UERANSIM **RLS** protocol toward a gNB over UDP and presents itself to the host
operating system as a **USB CDC-MBIM modem**, either through the Linux **USB
raw-gadget** interface or through its **built-in USB/IP server**. From the host's point of view it behaves like a real cellular modem
(ModemManager, MikroTik RouterOS, etc.); from the network's point of view it is a
standard 5G UE.

It is built to attach to an Open5GS / UERANSIM lab and exercise the full call
flow without any physical radio.

## Features

- **5G NAS**: registration (SUCI, Authentication/Milenage, Security Mode), PDU
  session establishment, periodic/mobility updates, graceful de-registration.
- **User plane**: Ethernet/IP PDU data path over RLS, decoupled onto dedicated
  RX/TX threads so throughput and ping latency do not track the USB control loop.
- **USB CDC-MBIM frontend**: device caps, registration/packet-service state,
  connect, IP configuration, SMS and voice services.
- **AT port** (CDC-ACM): a V.250 / TS 27.007 / TS 27.005 command interpreter
  over the same modem state as MBIM (identity, SIM, radio, registration, PDP
  contexts, SMS in PDU and text mode, calls, unsolicited codes). Commands it
  does not implement answer `ERROR`.
- **USB Audio** (optional `mbim-acm-audio` profile): a UAC1 sound card,
  8 kHz mono, carrying the call audio when no PCM socket client is connected.
- **SMS over IMS** (userspace, no extra network interface): a dedicated IMS PDU
  session, SIP `REGISTER` with AKA/MD5 digest, and SMS as SIP `MESSAGE`
  (`application/vnd.3gpp.sms`) carrying 3GPP RP-DATA. Both **mobile-originated**
  and **mobile-terminated** directions, including the RP-ACK.

## Requirements

- One USB backend:
  - **Raw Gadget** (default, Linux only): the `raw_gadget` kernel module and a
    UDC, e.g. the one of `dummy_hcd` for a fully virtual setup;
  - **USB/IP** (Linux or macOS): no USB kernel module on the VirtualLTE host;
    the host that uses the modem runs the standard Linux USB/IP client
    (`usbip`, `vhci_hcd`). Needed for the audio profile (isochronous).
- A reachable gNB (UERANSIM-compatible RLS endpoint) and a 5G core (e.g. Open5GS).
- SMS over IMS additionally needs an IMS core: an `ims` DNN provisioned in the
  SMF with a **P-CSCF** address, and a reachable P-CSCF / IP-SM-GW.

## Building

The IMS stack is built on **PJSIP/PJMEDIA 2.18** (pjproject). No distribution
ships `libpjproject-dev`, so the pinned upstream release is built once,
checksum-verified, into `third_party/pjproject` (ignored by git) and linked
statically:

```sh
tools/build-pjproject.sh   # once: download, verify SHA-256, build, install
make                       # produces ./virtuallte
make check                 # unit and integration tests
```

The Makefile picks up `third_party/pjproject` automatically (any other
`libpjproject` visible to `pkg-config` also works). On macOS
(`brew install pjproject`) the same binary builds with the USB/IP backend
only, and `make check` runs.

## Debian package

```sh
dpkg-buildpackage -us -uc -b   # builds the pinned pjproject first if needed
sudo apt install ../virtuallte_*.deb
```

The package installs:

- `/usr/sbin/virtuallte` — the executable.
- `/lib/systemd/system/virtuallte@.service` — a systemd template, one unit per UE.
- `/lib/systemd/system/virtuallte-gadget@.service` — loads `raw_gadget` (and
  `dummy_hcd` for `driver=dummy_udc`) before a **Raw Gadget** instance only.
- `/lib/systemd/system/virtuallte-attach@.service` — attaches a **USB/IP**
  instance to the local `vhci_hcd` when its config sets `auto_attach=true`.
- `/usr/libexec/virtuallte/usb-setup` — the helper behind both.
- `/etc/modprobe.d/virtuallte.conf.example` — an **inert** CDC-driver blacklist (see below).
- `/etc/virtuallte/ue1.conf.example` — a sample configuration.

> ℹ️ **CDC-driver blacklist — shipped disabled.**
> `/etc/modprobe.d/virtuallte.conf.example` blacklists the host CDC drivers
> (`cdc_acm`, `cdc_mbim`, `cdc_wdm`, `cdc_ncm`, `cdc_ether`, `usbnet`). It is
> **not active** (modprobe.d only reads `*.conf`). Enable it only for the
> **USBIP → QEMU** export workflow, where the *local* host must not grab the
> virtual gadget:
> ```sh
> sudo cp /etc/modprobe.d/virtuallte.conf.example /etc/modprobe.d/virtuallte.conf
> sudo update-initramfs -u   # then reboot
> ```
> **Do not enable it on a host that needs its own local USB modems.**

## Running

### As a systemd service (recommended)

The service is a **template**: the instance name maps to a config file in
`/etc/virtuallte/`. For an instance `ue1`:

```sh
sudo cp /etc/virtuallte/ue1.conf.example /etc/virtuallte/ue1.conf
sudo editor /etc/virtuallte/ue1.conf            # set SIM, MCC/MNC, gNB address…
sudo systemctl enable --now virtuallte@ue1
journalctl -u virtuallte@ue1 -f
```

Run several UEs by creating more config files (`ue2.conf`, …) and enabling
`virtuallte@ue2`, etc. Give each USB/IP instance its own `[usbip] port`.

Per instance, systemd prepares the host for its backend: Raw Gadget instances
get `raw_gadget` (and `dummy_hcd`) loaded first; a USB/IP instance with
`[usbip] auto_attach=true` is attached to this host's `vhci_hcd` once
started (the `usbip` package is then needed) and detached before it stops.
Each instance only ever detaches its own device.

### Manually

```sh
# Raw Gadget backend
sudo modprobe raw_gadget dummy_hcd
sudo ./virtuallte --config /etc/virtuallte/ue1.conf

# USB/IP backend ([usb] backend=usbip): the server itself needs no root
# and no kernel module (default configuration)
./virtuallte --config ue1.conf
# on the Linux host using the modem (package usbip):
sudo modprobe vhci-hcd
sudo usbip --tcp-port 3240 attach -r <server> -b 1-1   # [usbip] port, busid
sudo usbip port                                         # find the port to...
sudo usbip detach -p <port>                             # ...detach it
```

### USB backends and profiles

`[usb] backend` selects the transport, `[usb] profile` the composition; any
profile works with any backend that can carry it:

| profile | interfaces | backend |
|---|---|---|
| `mbim-acm` (default, alias `mbim`) | 0-1 MBIM, 2-3 CDC-ACM AT port; byte-identical to the historical device | both |
| `mbim-acm-audio` | the same, plus 4-6 USB Audio Class 1 | USB/IP (isochronous) |

Both use 2c7c:0800 by default (`[usb] vid`/`pid` change it). The USB/IP
server listens on `127.0.0.1:3240` by default; set `[usbip] listen` to serve
other hosts (USB/IP has no authentication: use a trusted network). The call
audio goes to a connected PCM socket client first (`[voice] audio_socket`,
the Cuttlefish contract), otherwise to the USB sound card while the host
streams.

## Configuration

INI-style file. See `/etc/virtuallte/ue1.conf.example` for a complete sample.
Key sections:

| Section            | Purpose                                                        |
|--------------------|---------------------------------------------------------------|
| `[device]`         | IMEI and device identity strings.                             |
| `[sim]`            | IMSI, ICCID, Ki (`key`), `opc`, `amf`.                        |
| `[network]`        | `mcc`, `mnc`, `dnn`, operator name, `pdu_type`, `slice_sst`.  |
| `[ran]`            | `gnb_address`, `gnb_port` (RLS, default 4997).                |
| `[backend]`        | `mode=real`.                                                  |
| `[ims]`            | `enabled` — enable IMS (SMS, voice); `realm`/`impi`/`impu` overrides. |
| `[sms]`            | `enabled`, `transport` (`ims`), `sca` (default SMSC address), `smsc_psi`. |
| `[voice]`          | `enabled` — IMS voice (MMTel); `audio_socket` — PCM socket path, `audio_socket_mode` (default `0660`). See [docs/ims-voice.md](docs/ims-voice.md). |
| `[logging]`        | global `level`; `[logging.domains]` for per-domain levels.    |

Log domains include `mbim`, `ran`, `mm`, `sm`, `up`, `rrc`, `nas`, `ims`.

## SMS over IMS — network side

SMS over IMS only works if the network can deliver it. In Open5GS `smf.yaml`,
the `ims` DNN must advertise a P-CSCF, and that P-CSCF must be IP-reachable from
the UPF data network and able to route SIP `MESSAGE` to an IP-SM-GW / SMSC:

```yaml
  session:
    - subnet: 10.46.0.0/16
      gateway: 10.46.0.1
      dnn: ims
  p-cscf:
    - 10.46.0.10
```

## License

VirtualLTE is licensed under the **GNU Affero General Public License v3.0 or
later** (AGPL-3.0-or-later). See the [`LICENSE`](LICENSE) file for the full text.
