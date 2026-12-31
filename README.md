# VirtualLTE

VirtualLTE is a **virtual 5G modem**. On one side it is a 5G UE (User
Equipment) that connects to a [UERANSIM](https://github.com/aligungr/UERANSIM)
gNB over the network, without any radio hardware. On the other side it appears
to an operating system as an ordinary **USB modem** (CDC-MBIM, with an AT
port), which ModemManager, MikroTik RouterOS or an Android virtual device can
use like a real one.

It runs in user space, one process per modem, and is meant for laboratories,
integration tests and development around private 5G cores: registration,
mobile data, SMS and voice calls over IMS, end to end.

```
 OS or virtual device ── USB (MBIM, AT, audio) ── VirtualLTE ── RLS/UDP ── UERANSIM gNB ── 5G core ── IMS core
```

Despite its name, only 5G standalone is implemented: there is no LTE or EPC
mode.

- **New here?** Install the [packages](#installation), follow [Quick
  start](#quick-start), then the [integration guide](docs/integration.md) for
  UERANSIM, Open5GS, Kamailio and Cuttlefish.
- **Upgrading?** Read [docs/upgrade.md](docs/upgrade.md) first: from 0.3.1, the
  type of the DNNs in the core may have to change; from 0.3.0, manual steps are
  needed.
- **What works, what is not tested yet, and the known limits** are listed in
  [docs/compatibility.md](docs/compatibility.md).

## Features

- **5G registration and sessions**: 5G-AKA, NAS security, registration
  updates, service requests and paging, PDU sessions with QoS rules, network
  back-off timers, recovery after a lost radio link.
- **Mobile data** over MBIM, in IPv4, IPv6 or both.
- **SMS over IMS**, sent and received, through MBIM, AT or the command line.
- **Voice calls over IMS** (G.711), off by default, with the audio on a PCM
  socket or a USB sound card.
- **IMS security**: AKAv2-SHA-256 and AKAv1-MD5, and optional IPsec with the
  P-CSCF for the registration, SMS and call signalling.
- **Durable virtual USIM**: the sequence numbers of 5G and IMS authentication
  survive a restart, so a replayed challenge is not answered twice.
- **Two USB backends**: Linux Raw Gadget, or a built-in USB/IP server that needs
  no kernel module on its host.
- **`vlte`**, a command-line client with JSON output and events, and several
  instances side by side on one host.

## Requirements

- **Linux** with systemd for the packages (Debian 12, Ubuntu 24.04; amd64 and
  arm64). macOS can build and run it for development, with USB/IP only.
- **A USB backend**, either:
  - Raw Gadget (the default, Linux only): the `raw_gadget` kernel module and a
    USB device controller, for example the virtual one of `dummy_hcd`;
  - USB/IP: the host that uses the modem runs the standard Linux client
    (`usbip`, `vhci_hcd`). It is required for the USB sound card.
- **A 5G network**: a gNB from the official UERANSIM v3.4.0 release, unmodified,
  and a 5G core such as Open5GS. That gNB carries IPv4 sessions only
  ([IPv4 and IPv6](docs/integration.md#ipv4-and-ipv6)).
- **For SMS and calls**, an IMS core reached through an `ims` DNN that announces
  a P-CSCF ([docs/ims.md](docs/ims.md#network-requirements)).

## Installation

Take the packages of your distribution: those of Ubuntu 24.04 need a newer libc
and do not install on Debian 12.

```sh
sudo apt install ./virtuallte_*.deb ./virtuallte-tools_*.deb
```

- `virtuallte`: the daemon, its systemd units, `virtuallte-usim` (the
  administration of the USIM state, used through `vlte usim`) and a sample
  configuration, `/etc/virtuallte/ue1.conf.example`.
- `virtuallte-tools`: `vlte`, and the voice tools `vlte-voice` and
  `vlte-audio`.

## Quick start

Each modem is an **instance** with its own configuration file. For an instance
named `ue1`:

```sh
sudo cp /etc/virtuallte/ue1.conf.example /etc/virtuallte/ue1.conf
sudo editor /etc/virtuallte/ue1.conf
```

Set at least the subscriber (`[sim] imsi`, `mnc_length`, `key`, `opc`), the
network (`[network] mcc`, `mnc`, `dnn`) and the gNB (`[ran] gnb_address`). Then
declare the USIM and start the instance:

```sh
sudo vlte usim declare-new IMSI confirm         # new secrets only, see below
sudo systemctl enable --now virtuallte@ue1
sudo usermod -aG virtuallte "$USER"             # vlte without root; log in again
vlte -i ue1 status
```

`declare-new` states that the K and OPc of this subscriber have never been used
to authenticate anywhere. If they have, the instance does not register until
their sequence number is imported or they are renewed:
[docs/usim.md](docs/usim.md#setting-up-a-usim).

For more modems, add `ue2.conf` and start `virtuallte@ue2`. Names are lower case
(`[a-z0-9][a-z0-9_-]{0,31}`), and each USB/IP instance needs its own
`[usbip] port`.

Some commands to go on with:

```sh
vlte list                                        # the instances of this host
vlte -i ue1 sms send +12025550101 hello
vlte -i ue1 voice dial +12025550101 --wait       # needs [voice] enabled=true
vlte -i ue1 monitor                              # follow the events
journalctl -u virtuallte@ue1 -f
```

### USB/IP

With `[usb] backend=usbip`, the modem is served over TCP. Set
`[usbip] auto_attach=true` to attach it to the same host, or attach it from
another Linux host:

```sh
sudo modprobe vhci-hcd
sudo usbip --tcp-port 3240 attach -r <server> -b 1-1
```

USB/IP has no authentication: the server listens on `127.0.0.1` by default, and
should serve other hosts on a trusted network only. See
[docs/usb.md](docs/usb.md).

### Without systemd

```sh
sudo modprobe raw_gadget
sudo modprobe dummy_hcd
sudo ./virtuallte --config /etc/virtuallte/ue1.conf      # Raw Gadget needs root
./virtuallte --config ue1.conf                           # USB/IP does not
```

The USIM is then set up by hand: [docs/usim.md](docs/usim.md#without-systemd).

### Passing the modem to a virtual machine

`/etc/modprobe.d/virtuallte.conf.example` is a blacklist of the CDC drivers, for
hosts that must not use the modem themselves because they pass it to a virtual
machine. It is inactive as shipped. Do not enable it on a host that has its own
USB modems.

```sh
sudo cp /etc/modprobe.d/virtuallte.conf.example /etc/modprobe.d/virtuallte.conf
sudo update-initramfs -u   # then reboot
```

## Configuration

An INI file per instance. Every key and its default are in
[docs/configuration.md](docs/configuration.md).

| Section | Purpose |
|---|---|
| `[device]` | IMEI and identity strings of the modem |
| `[sim]` | Subscriber: IMSI, MNC length, K, OPc, optional number |
| `[network]` | Serving PLMN, data DNN, operator name, slice |
| `[data]` | Automatic reconnection of the data session |
| `[ran]` | Address of the gNB, UERANSIM protocol version |
| `[ims]`, `[sms]`, `[voice]` | IMS registration and IPsec, SMS, calls |
| `[usb]`, `[raw_gadget]`, `[usbip]` | USB backend, profile and identifiers |
| `[pcap]`, `[logging]`, `[diag]`, `[debug]` | Captures, logs, diagnostics |

Debug logs, captures and the crypto diagnostic may contain subscriber data or
keys. They are off by default.

## Building from source

```sh
sudo apt install build-essential pkg-config libssl-dev curl ca-certificates python3
make pjproject   # once: download, verify and build the pinned PJSIP
make             # ./virtuallte and ./virtuallte-usim
make check       # unit and integration tests
```

The IMS stack uses PJSIP 2.18, which Debian and Ubuntu do not package. `make
pjproject` builds the pinned upstream release into `third_party/pjproject`; it
is the only target that uses the network. OpenSSL 3.0 or later is needed.

`sudo make install` installs the daemon, the units and the tools. With
`DESTDIR`, run `systemd-sysusers` and `systemd-tmpfiles --create` on the target
afterwards. To build the Debian packages:

```sh
sudo apt install debhelper
dpkg-buildpackage -us -uc -b
```

On macOS: `brew install pkg-config openssl`, then `make pjproject` and `make`. More in
[docs/development.md](docs/development.md).

## Documentation

| Getting started | |
|---|---|
| [integration.md](docs/integration.md) | Connecting UERANSIM, Open5GS, Kamailio and Cuttlefish; troubleshooting |
| [compatibility.md](docs/compatibility.md) | Tested versions and functions, known limitations |
| [upgrade.md](docs/upgrade.md) | Upgrading from 0.3.0 |

| Reference | |
|---|---|
| [configuration.md](docs/configuration.md) | Every configuration key |
| [cli.md](docs/cli.md) | The `vlte` command |
| [usim.md](docs/usim.md) | The virtual USIM: setup, recovery, stored data |
| [usb.md](docs/usb.md) | USB backends and profiles, AT port, sound card |
| [mbim.md](docs/mbim.md) | What an MBIM host sees |
| [at-commands.md](docs/at-commands.md) | AT commands for attach, data and registration |
| [ims.md](docs/ims.md) | IMS registration, IPsec, SMS |
| [ims-voice.md](docs/ims-voice.md) | Voice calls and their audio |

| For developers | |
|---|---|
| [architecture.md](docs/architecture.md) | Components, threads, data paths |
| [control-protocol.md](docs/control-protocol.md) | Driving an instance from a program |
| [ims-protocol.md](docs/ims-protocol.md) | IMS timers, retries, IPsec, for reading a SIP trace |
| [development.md](docs/development.md) | Building, tests, benchmark |

## License

VirtualLTE is licensed under the **GNU Affero General Public License v3.0 or
later** (AGPL-3.0-or-later). See [`LICENSE`](LICENSE).
