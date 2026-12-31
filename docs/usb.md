# USB device: backends, profiles, AT port, audio

The USB side of VirtualLTE: how the device reaches the host, what it
enumerates as, and how its AT port and sound card behave. MBIM itself is in
[mbim.md](mbim.md); the keys are in [configuration.md](configuration.md#usb).

## Backends

`[usb] backend` selects the transport:

| Backend | Host side | Notes |
|---|---|---|
| `raw-gadget` (default) | Linux only: the `raw_gadget` kernel module and a UDC (`[raw_gadget] driver`/`device`, by default `dummy_udc` / `dummy_udc.0` from `dummy_hcd`, for a fully virtual setup on the same machine). | Runs as root (`/dev/raw-gadget`). No isochronous transfers. |
| `usbip` | The built-in USB/IP server, Linux or macOS, with no USB kernel module on the VirtualLTE host. The host that uses the modem runs the standard Linux USB/IP client (`usbip`, `vhci_hcd`). | Needs no root. One client session at a time. Supports isochronous transfers. |

USB/IP has neither authentication nor encryption. The server listens on
`127.0.0.1:3240` by default; set `[usbip] listen` to serve other hosts, and
then only on a trusted network or with access to the port restricted. Give
each instance its own `[usbip] port`.

Attaching a USB/IP device by hand, on the Linux host that uses the modem:

```sh
sudo modprobe vhci-hcd
sudo usbip --tcp-port 3240 attach -r <server> -b 1-1   # [usbip] port, busid
sudo usbip port                                         # find the port to...
sudo usbip detach -p <port>                             # ...detach it
```

Under systemd, `[usbip] auto_attach=true` makes `virtuallte-attach@<instance>`
attach the device to the local `vhci_hcd` after the daemon starts and detach it
before it stops (the `usbip` package is then needed). Each instance only ever
detaches its own device.

## Profiles

`[usb] profile` selects the composition; any profile works with any backend
that can carry it:

| Profile | Interfaces | Backend |
|---|---|---|
| `mbim-acm` (default, alias `mbim`) | 0-1 MBIM, 2-3 CDC-ACM AT port | both |
| `mbim-acm-audio` | the same, plus 4-6 USB Audio Class 1 | `usbip` only (isochronous) |

Both use 2c7c:0800 by default (`[usb] vid`/`pid` change it); the serial
number string is `[device] serial`. `mbim-acm-audio` with the Raw Gadget
backend is refused at startup.

On the host, the expected drivers are `cdc_mbim` (interfaces 0-1),
`cdc_acm` (2-3) and `snd-usb-audio` (4-6).

### CDC-driver blacklist

The package ships `/etc/modprobe.d/virtuallte.conf.example`, an inert blacklist
of the host CDC drivers (`cdc_acm`, `cdc_mbim`, `cdc_wdm`, `cdc_ncm`,
`cdc_ether`, `usbnet`). It is for a workflow where the local host must not bind
the virtual device, for example when it is passed on to a virtual machine. See
the [README](../README.md#passing-the-modem-to-a-virtual-machine).

## AT port

The CDC-ACM interface carries a V.250 / TS 27.007 / TS 27.005 command
interpreter over the same modem state and actions as MBIM: identity, SIM,
radio (`+CFUN`), registration, attach (`+CGATT`), PDP contexts (`+CGDCONT`,
`+CGACT`, see [at-commands.md](at-commands.md)), SMS in
PDU and text mode (`+CMGF`, `+CMGS`, `+CMGR`, `+CMGL`, `+CMGD`, `+CNMI`,
`+CSCA`, `+CPMS`), calls (`ATD`, `ATA`, `ATH`, `+CHUP`, `+CLCC`, `+CLIP`) and
unsolicited result codes (`+CMTI` on an incoming SMS). The SMS store, the
radio state and the calls are the ones MBIM and `vlte` see. Other commands
answer `ERROR`.

Limits:

- Registration is 5GS only: `+C5GREG` follows the engine (and adds AcT 11,
  NR, once registered with `<n>=2`), `+COPS` reports AcT 11, while `+CREG`,
  `+CGREG` and `+CEREG` stay 0. A host that polls only `+CREG` sees the modem
  unregistered. With `AT+C5GREG=3`, the cause of a refusal is added, for example
  `+C5GREG: 3,3,,,,,,0,7`.
- `+CSQ` answers `99,99`: no signal is modelled.
- There is no `+CMGC`.

## USB audio (`mbim-acm-audio`)

A UAC1 sound card, 8 kHz, 16-bit, mono, carrying the call audio when no PCM
socket client is connected (see [ims-voice.md](ims-voice.md#audio-routing)).
Playback on the host is the call uplink, capture the downlink. Outside a call,
the host plays into nothing and captures silence. Audio starts and stops with
the host's streaming alternate settings.

```sh
# Linux host using the modem
sudo modprobe vhci-hcd snd-usb-audio
sudo usbip attach -r <server> -b 1-1
arecord -D hw:<card>,0 -f S16_LE -r 8000 -c 1 -d 10 cap.wav
```
