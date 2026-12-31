# Configuration

One INI file per instance, usually `/etc/virtuallte/<instance>.conf`. The
package installs a commented sample, `/etc/virtuallte/ue1.conf.example`
(`packaging/ue.conf.example` in the source tree).

## Where the configuration comes from

- `--config FILE`; without it, the path in the `FAKE_MBIM_CONFIG`
  environment variable; without either, the built-in defaults below.
- `--instance NAME` names the instance (default: the file name without
  `.conf`); see [cli.md](cli.md#instances-and-selection).
- Two optional positional arguments override `[raw_gadget] device` and
  `driver`: `virtuallte [--config FILE] [UDC_DEVICE [UDC_DRIVER]]`.

An invalid file stops the daemon before it starts: a load error names the
key (`failed to load config file: <path>: <reason>`); a value rejected by
the final validation gives `invalid UE instance config`.

## Syntax

- `[section]` headers, `key = value` lines; spaces around keys and values
  are trimmed. Section and key names are case-insensitive.
- Comments are whole lines starting with `#` or `;`. A comment after a
  value is **not** stripped: it becomes part of the value.
- Booleans: `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`
  (case-insensitive). Any other value is refused at load with an error
  naming the section and key.
- Unknown sections and keys are ignored.

## `[device]`

Identity reported to the host (MBIM `DEVICE_CAPS`, the AT port,
`vlte status`).

| Key | Default | Meaning |
|---|---|---|
| `imei` | `867530900000001` | IMEI. |
| `manufacturer` | `Quectel` | Must not be empty. |
| `model` | `RM520N-GL` | Must not be empty. |
| `firmware` | `FAKA01` | Must not be empty. |
| `serial` | `deadbeef0001` | Also the USB serial-number string: printable ASCII only. |

## `[sim]`

| Key | Default | Meaning |
|---|---|---|
| `sim_present` | `true` | `false` simulates a modem without a SIM. |
| `imsi` | `208010123456789` | MCC, MNC and subscriber number, 15 digits at most. |
| `mnc_length` | `2` | Number of MNC digits in `imsi`, 2 or 3. **Required with `imsi`.** |
| `hplmn` | — | Alternative to `mnc_length`: the MCC and MNC, 5 or 6 digits. |
| `iccid` | `8933012345678901234` | ICCID (required with a SIM). |
| `msisdn` | empty | Phone number shown to the host, 20 digits at most. IMS does not use it. |
| `key` | `00112233445566778899aabbccddeeff` | Subscriber key K (hex, 32 digits), for Milenage. |
| `opc` | `63bfa50ee6523365ff14c1f45f88737d` | OPc (hex, 32 digits). |
| `op` | — | Operator key OP (hex, 32 digits), instead of `opc`. The OPc is computed from it and `key`. |
| `amf` | — | Ignored, accepted for older files. |
| `state_dir` | [see below](#the-usim-state) | Directory of the USIM state, an absolute path. |

Up to 0.3.0, `op` was another name for `opc`: see
[upgrade.md](upgrade.md#configuration-changes).

The home network comes from `imsi` and `mnc_length`, not from `[network]`:
[mbim.md](mbim.md#home-serving-and-registered-plmn).

### The USIM state

The USIM saves its state on disk ([usim.md](usim.md)), in the first of these
directories:

1. `[sim] state_dir`. Under systemd, a directory outside `/var/lib/virtuallte`
   needs a drop-in with `ReadWritePaths=`;
2. `/var/lib/virtuallte/<instance>` under systemd (`$STATE_DIRECTORY`);
3. `$XDG_STATE_HOME/virtuallte/<instance>`, for a daemon run by a normal user when
   the variable is set;
4. `/var/lib/virtuallte/<instance>`.

A normal user must be in the `virtuallte-usim` group.

## `[network]`

| Key | Default | Meaning |
|---|---|---|
| `mcc` | `208` | Serving PLMN MCC, 3 digits. |
| `mnc` | `01` | Serving PLMN MNC, 2 or 3 digits. |
| `dnn` (alias `apn`) | `internet` | DNN of the host data session. Must not be empty. |
| `operator_long` | `VirtualLTE` | Operator name shown while registered (20 characters at most over MBIM). |
| `operator_short` | `VirtualLTE` | Short operator name, for `+COPS`. |
| `pdu_type` | `ipv4` | PDU session type requested: `ipv4`, `ipv6` or `ipv4v6`. |
| `slice_sst` | `1` | SST of the requested S-NSSAI; `0` omits the requested NSSAI. |

`mcc` and `mnc` are those of the gNB. When they differ from the home network of
the SIM, the modem reports roaming.

## `[data]`

| Key | Default | Meaning |
|---|---|---|
| `auto_reconnect` | `true` | Open the data session again when it was lost. With `false`, the host has to ask again. |

This applies to sessions opened by the modem itself, by AT or by `vlte`. An MBIM
host always reconnects by itself
([mbim.md](mbim.md#no-automatic-recovery-for-the-mbim-host)). A session closed by
the host stays closed.

## `[ran]`

| Key | Default | Meaning |
|---|---|---|
| `gnb_address` | `127.0.0.1` | IPv4 address or host name of the gNB. |
| `gnb_port` | `4997` | gNB RLS UDP port. |
| `rls_version` | `3.4.0` | Version of the UERANSIM gNB. It must match exactly: the gNB ignores other versions. |

## `[ims]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | IMS: the internal `ims` PDU session and SIP registration. Needed by SMS and voice. |
| `realm` | home network domain | Override of `ims.mnc<MNC>.mcc<MCC>.3gppnetwork.org` of the home PLMN. |
| `impi` | `<imsi>@<realm>` | Override of the private user identity. |
| `impu` | — | Public identity to register, a `sip:` URI. Calls and SMS use it only if the network [returns it](ims.md#public-user-identity). |
| `ipsec` | `disabled` | `disabled` or `required`. See [ims.md](ims.md#ims-ipsec). |
| `ipsec_policy` | `standard` | `standard` (AES-GCM) or `lab-compat` (adds AES-CBC with HMAC, needed by Kamailio). |
| `aka_policy` | `standard` | `standard`, `strict` or `lab-legacy`: the [authentication algorithms](ims.md#aka-algorithms) accepted. `lab-legacy` cannot be used with IPsec. |
| `ipsec_port_range` | `5100-5199` | Ports of the UE for protected SIP, at least 4. 5060-5062 and 40000-40007 are skipped. |
| `max_refresh_interval_s` | `0` | Refresh the registration at least this often, 60 to 86400 seconds. `0`: only before it expires. |

## `[sms]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | SMS over IMS. |
| `sca` | empty | Service centre address, for messages that carry none. The host may change it. |
| `smsc_psi` | empty | `sip:` or `tel:` URI that outgoing SMS are sent to. Empty: the service centre, else the recipient. |

## `[voice]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | IMS voice (MMTel). Requires `[ims] enabled`. |
| `audio_socket` | empty | Absolute path of the [PCM socket](ims-voice.md#pcm-socket). Empty: no socket. |
| `audio_socket_mode` | `0660` | Permissions of the socket, octal. |

See [ims-voice.md](ims-voice.md#configuration).

## `[usb]`

| Key | Default | Meaning |
|---|---|---|
| `backend` | `raw-gadget` | `raw-gadget` (or `raw_gadget`) or `usbip`. |
| `profile` | `mbim-acm` | `mbim-acm` (alias `mbim`) or `mbim-acm-audio`. `mbim-acm-audio` needs `backend=usbip`. |
| `vid` | `2c7c` | USB vendor ID, hexadecimal (`0x` prefix optional). |
| `pid` | `0800` | USB product ID, hexadecimal. |

See [usb.md](usb.md).

## `[raw_gadget]` (or `[raw-gadget]`)

| Key | Default | Meaning |
|---|---|---|
| `driver` | `dummy_udc` | UDC driver name. |
| `device` | `dummy_udc.0` | UDC device name. |

## `[usbip]`

| Key | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1` | Address (or host name) the USB/IP server listens on. USB/IP has no authentication or encryption: keep the loopback unless remote clients must attach, and then restrict access to the port. |
| `port` | `3240` | TCP port, 1-65535. Give each instance its own. |
| `busid` | `1-1` | Bus ID exported (what `usbip attach -b` names): letters, digits and `.-:_`. |
| `auto_attach` | `false` | Under systemd, `virtuallte-attach@<instance>` attaches the device to this host's `vhci_hcd` after start and detaches it before stop. |

## `[pcap]`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `false` | Capture the IMS session: SIP and the audio of calls. |
| `path` | empty | Capture file, for Wireshark or `tcpdump`. |
| `inner_path` | empty | Second file with the SIP in clear when IPsec is used. Independent of `enabled`. |

The files are overwritten at each start. Under systemd, put them in
`/var/log/virtuallte`; another directory needs a drop-in with `ReadWritePaths=`.

With IPsec, `path` shows the encrypted packets and `inner_path` the SIP messages
before encryption and after decryption. To decrypt the first one instead, see
[`vlte ims ipsec export`](cli.md#ims-ipsec-export).

Captures contain subscriber data: protect them.

## `[logging]` and `[logging.domains]`

Logs go to standard error (the journal under systemd), one line per event:
`[HH:MM:SS.mmm][LVL][domain] message`.

| Key | Default | Meaning |
|---|---|---|
| `[logging] level` | `info` | Global level: `off` (nothing), `error`, `warn`, `info`, `debug` or `trace`. Any other value is refused. |
| `[logging.domains] <domain>` | — | Level of one domain, overriding the global level. |

Domains: `mbim`, `acm`, `ep0`, `core`, `engine`, `mm`, `sm`, `up`, `ran`,
`rrc`, `nas`, `qmi`, `sbrg` (alias `state_bridge`), `ims`. Unknown domain
names and levels are refused. A domain set to `off` is silent whatever the
global level.

```ini
[logging]
level = info

[logging.domains]
ims = debug
ran = warn
```

`trace` writes every SIP message to the log. Treat `debug` and `trace` logs as
sensitive.

## `[diag]`

| Key | Default | Meaning |
|---|---|---|
| `crypto` | `false` | Write the authentication values and keys of 5G, IMS and IPsec to the log, tagged `[crypto]`. For diagnosis only: the log then contains secrets. |

It can also be switched at run time: [`vlte diag crypto`](cli.md#diag-crypto).

## `[debug]`

| Key | Default | Meaning |
|---|---|---|
| `backstop_ms` | `1000` | Longest sleep of the main threads, 0 (no limit) to 60000 ms. See [architecture.md](architecture.md#wake-ups). |
