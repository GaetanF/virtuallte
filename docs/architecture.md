# Architecture

VirtualLTE is one process per UE instance. It sits between two worlds:

- toward the **host**, a USB device (CDC-MBIM, a CDC-ACM AT port and, in
  the `mbim-acm-audio` profile, a USB Audio Class 1 sound card), carried by
  Raw Gadget or by the built-in USB/IP server;
- toward the **network**, a 5G UE speaking UERANSIM RLS over UDP to a gNB,
  with NAS (5GMM/5GSM) and a minimal RRC, plus an IMS client (PJSIP) that
  runs over an internal PDU session.

Every frontend (MBIM, AT, control socket) works on the same modem state and
the same actions, so they always agree.

```
            host                                       network
  MBIM ctrl ─┐                                    ┌─ RLS/UDP ── gNB ── 5GC
  AT port  ──┼─ EP0 thread ── state bridge ── engine thread ─┤
  vlte ctl ──┘   (frontends)                      └─ vlte-rls-rx (link)
  MBIM data ── vlte-mbim-ul / -dl ─── user plane ─┘
                                        │ internal IMS PDU
                         vlte-ims (PJSIP: REGISTER, SMS, calls)
                           ├─ PCM socket (vlte-audio)
                           └─ USB audio (vlte-uac-out / -in)
```

## Components

| Directory | Role |
|---|---|
| `src/main.c` | Loads the configuration, takes the instance lock, builds the USB profile and backend, starts the state bridge, the AT port, the control socket and the endpoint threads, then runs the EP0 loop (`core_run`). |
| `src/core.c` | The USB function layer: MBIM control (encapsulated commands, response queue, `RESPONSE_AVAILABLE` notifications), the MBIM data threads, the EP0 tick, deferred MBIM answers (`CONNECT`, `SMS_SEND`). |
| `src/usb/` | Transport-independent USB device core (`usb_dev.c`: descriptors, configuration, standard EP0 requests, endpoint I/O), the profiles (`usb_profile.c`), and the two backends: `usb_raw_gadget.c` and the USB/IP server (`usb_usbip.c`, `usbip_engine.c`, `usbip_proto.c`). |
| `src/mbim_frontend/` | MBIM message handlers (Basic Connect, SMS, the vendor voice service), indications, subscriptions, NTB16 framing, wire builders. |
| `src/acm/`, `src/at/` | The AT port: ACM endpoint threads (`at_port.c`) and the V.250 / TS 27.007 / TS 27.005 interpreter (`at_engine.c`, `sms_codec.c`). |
| `src/ctl/` | The per-instance control socket: I/O thread (`ctl_port.c`) and command execution (`ctl_cmd.c`). See [cli.md](cli.md). |
| `src/modem_state/` | `g_modem_state`: the host-facing modem state shared by MBIM, AT and the control socket. |
| `src/state_bridge/` | Owns the UE engine and its thread, the IMS service and the optional pcap writer; translates engine snapshots into modem state and MBIM indications; queues commands, incoming SMS and wake-ups between threads. |
| `src/ue_engine/` | The UE: the durable USIM state (`ue_usim_state.c`, `ue_usim_registry.c`, see [usim.md](usim.md)), 5GMM (`ue_mm.c`), 5GSM (`ue_sm.c`), NAS codec and security (`ue_nas_*.c`: Milenage, KDF, NIA2/NEA2), minimal RRC UPER codec (`ue_rrc.c`), RLS codec (`ue_rls.c`), the RAN transport (`ue_ran_transport.c`), gNB name resolution (`ue_ran_resolver.c`) and the user plane (`ue_up.c`). |
| `src/apn_context/` | The list of APN/DNN contexts (host data contexts and the internal `ims` context). |
| `src/ims_service/` | The IMS client: worker thread, SIP engine on PJSIP with a custom transport (`ims_sip_engine.c`), registration (`ims_registration.c`, IMS AKA and digest), SMS over IMS (`ims_sms.c`, `ims_rpdata.c`, `ims_sms_tracker.c`), calls and media (`ims_call.c`, `ims_media.c`, `ims_service_voice.c`), IPv4/UDP framing for the internal PDU (`ims_ip.c`). |
| `src/voice/` | The PCM socket server (`voice_audio.c`) and the PCM bridge to USB audio (`usb_pcm.c`). |
| `src/uac/` | The USB Audio Class 1 function: its two isochronous endpoint threads and alternate-setting handling. |
| `src/runtime/` | Configuration loading and validation (`ue_instance_config.c`), PLMN helpers (`ue_plmn.c`), timers, instance name and runtime directory with its lock (`instance.c`). |
| `src/common/` | Logging, the pcap writer, the endpoint worker helper, thread naming, the OpenSSL facade (`vlte_crypto.c`). |

## Threads

Threads are named `vlte-<role>` (visible in `top -H`, `/proc/<pid>/task/*/comm`,
gdb). The EP0 thread is the main thread and keeps the process name.

| Thread | Owns |
|---|---|
| main (EP0) | The EP0 loop (`usb_dev_run`): USB control events, then the tick (`core_ep0_tick`). MBIM command handling, the AT engine, control socket commands, `state_bridge_poll()`, deferred MBIM answers and indications all run here, so they never interleave. |
| `vlte-engine` | The UE engine (state bridge): executes radio/register/connect/disconnect commands, steps MM/SM/RRC and their timers, publishes the engine snapshot and the IMS PDU state. |
| `vlte-rls-rx` | The RAN link: sole reader of the RLS socket, sends heartbeats and acknowledgements, expires cells, routes downlink DATA to the user plane. |
| `vlte-rls-dns` | Only when `[ran] gnb_address` is a hostname: resolves it in a helper process (the daemon executable run again), so radio off and shutdown never wait for the resolver. |
| `vlte-mbim-ul` | Reads the MBIM data OUT endpoint, deframes NTB16 and injects each IP datagram into the user plane. |
| `vlte-mbim-dl` | Writes queued downlink NTBs to the MBIM data IN endpoint. |
| `vlte-acm-rx`, `vlte-acm-tx` | Move AT bytes between the ACM endpoints and the AT engine. |
| `vlte-uac-out`, `vlte-uac-in` | `mbim-acm-audio` only: the isochronous audio endpoints, to and from the PCM bridge. |
| `vlte-ims` | The IMS worker: owns every PJSIP object (registration, SMS relay, calls, media clock). |
| `vlte-audio` | The PCM socket server (accept/receive), when voice is on and `[voice] audio_socket` is set. |
| `vlte-ctl` | The control socket I/O: accepts clients, frames request lines, queues them for the EP0 thread, sends replies and events. |
| `vlte-rg-event` | Raw Gadget backend: reads USB events from the kernel. |
| `vlte-usbip-acc`, `vlte-usbip-hs`, `vlte-usbip-rx`, `vlte-usbip-tx`, `vlte-iso-clk` | USB/IP backend: acceptor, import handshake, one client session's receive and transmit, the isochronous frame clock. |

### Wake-ups

The EP0 loop, the engine thread and the RLS thread do not poll on a fixed
period. The EP0 loop sleeps in `poll()` on the backend's event descriptor and a
wake-up pipe until the earliest deadline the tick returned. Producers of tick
work (control socket requests, AT input, engine snapshot changes, IMS
registration, call list, SMS results) call `core_wake_ep0()`, which is
non-blocking, callable from any thread and latched: a wake raised during a tick
makes the loop tick again at once. The engine thread sleeps on a condition
variable until a command, an RLS event or its next MM/SM/RRC deadline.

Both loops have a safety net, `[debug] backstop_ms` (default 1000 ms): the
longest they sleep without a wake-up or deadline. A pass of the safety net
that finds work is logged as a missed wake-up.

The RLS thread never waits on the EP0 loop or the engine: downlink packets
go to non-blocking queues and RLS events only latch the engine's wake-up, so
heartbeats keep their cadence even when the host stops reading.

## Data paths

### Host data (MBIM)

```
uplink:   host ─ MBIM bulk OUT ─ vlte-mbim-ul (NTB16 deframe)
              ─ user plane (host PDU session) ─ RLS DATA ─ gNB
downlink: gNB ─ vlte-rls-rx ─ user plane ─ NTB16 frame ─ queue
              ─ vlte-mbim-dl ─ MBIM bulk IN ─ host
```

The user plane (`ue_up.c`) holds the host session (PSI 1 by default) and the
internal IMS session side by side and routes under its own lock, not the
engine's, so data never waits for an engine tick. Downlink packets are
delivered to the host only while the data session is active. The
blocking endpoint I/O stays on the two data threads, so a host that stops
draining the bulk IN endpoint cannot stall the EP0 loop or the RLS
heartbeats.

### QoS of a PDU session

The engine keeps the QoS rules and flow descriptions of each session and checks
them as TS 24.501 requires (§6.3.2.4, §6.4.1.3). Uplink packets are assigned to a
flow by the packet filters and the precedence of the rules (§6.2.5.1.3).

### IMS (internal PDU session)

When `[ims] enabled`, the state bridge provisions an internal `ims` DNN and the
engine establishes a second PDU session after registration, on the first free
PDU session identity from 2. This session is never visible to the host. The
engine thread publishes its state (UE address, P-CSCF address from the network)
to the IMS service.

```
uplink:   vlte-ims (PJSIP custom transport ─ IPv4/UDP built by ims_ip.c)
              ─ user plane (IMS PSI) ─ RLS DATA ─ gNB
downlink: gNB ─ vlte-rls-rx ─ user plane ─ IMS service queue ─ vlte-ims
```

No host socket is used for SIP or RTP: PJSIP sends and receives through the
custom transport only, and PJSIP never runs on the RLS thread (it only
enqueues datagrams). SIP uses local port 5062; RTP of call slot *i* uses
40000 + 2*i*, RTCP the next port. When `[pcap]` is on, every packet of this
session is written to the capture in both directions.

IMS IPsec (`[ims] ipsec = required`, see [ims.md](ims.md#ims-ipsec)) is
built in these layers, run by the IMS worker, which alone holds the SA sets.
The SA database lives in that worker, in user space: no XFRM state or
policy is installed in the host kernel. ESP is applied between PJSIP's
custom transport and the IMS PDU session: a datagram the transport emits is
encapsulated after it, and a received ESP packet is opened before the
transport sees it.

| File | Role |
|---|---|
| `src/common/vlte_crypto.c` | The only user of OpenSSL: HMAC, AES-GCM, AES-CBC |
| `src/ims_service/ims_secagree.c` | Security agreement: offer, parsing, choice of algorithms |
| `src/ims_service/ims_ipsec_kdf.c` | Key derivation (TS 33.203 Annex H and I) |
| `src/ims_service/ims_esp.c` | One set of four associations: ESP, anti-replay |
| `src/ims_service/ims_ipsec.c` | The sets of an instance and their lifetimes |
| `src/ims_service/ims_service_ipsec.c` | Which set each SIP message uses; refusal of clear SIP |

Keys and salts are written only by the crypto diagnostic channel, which is
off by default (see [configuration.md](configuration.md)).

### SMS

MO: an MBIM `SMS_SEND`, AT `+CMGS` or `vlte sms send` submits the PDU to the
IMS service, which sends RP-DATA in a SIP `MESSAGE` and tracks its RP-MR.
The EP0 tick polls the outcome and completes the deferred answer.

MT: the IMS worker decodes RP-DATA and hands the TPDU to the state bridge
queue; the EP0 tick moves it into the shared SMS store (8 entries), used by
MBIM, AT and the control socket alike, then announces it (MBIM indication,
`+CMTI`, control `sms` event). The RP-ACK is sent once the message is
accepted. See [ims.md](ims.md).

### Voice

The IMS worker runs the call signalling (pjsip-ua) and a 20 ms media clock:
each period it moves one PCM frame between the PJMEDIA stream and the audio
sink. The sink is the PCM socket client when one is connected, otherwise
the USB sound card while the host streams. Calls are controlled from the
MBIM voice service, AT (`ATD`, `ATA`, `+CLCC`) or `vlte voice`. See
[ims-voice.md](ims-voice.md).

## USB layer

`usb_dev.c` owns the descriptors, the configuration and alternate-setting
state and the standard EP0 requests; class requests go to the function
layer in `core.c`. A backend (`usb_backend.h`) only moves traffic:

- **Raw Gadget** hands it to a Linux UDC (`/dev/raw-gadget`), for example
  `dummy_hcd` for a fully virtual setup. It has no isochronous support.
- **USB/IP** exports the device over TCP to a Linux `vhci_hcd` client
  (`usbip attach`). One client session at a time; isochronous transfers are
  supported, so it is the only backend for `mbim-acm-audio`.

The MBIM control channel answers each encapsulated command through a
response queue: `RESPONSE_AVAILABLE` is signalled on the interrupt endpoint
and the host reads the answer with `GET_ENCAPSULATED_RESPONSE`.
Indications go through the same queue.

## Instance runtime

Each instance has a name (`--instance`, else the config file name) and a
runtime directory `<base>/<name>/` holding `control.sock` (and the audio
socket, when `[voice] audio_socket` points there). The base is
`$VLTE_RUNTIME_DIR`, else `$XDG_RUNTIME_DIR/virtuallte` for a non-root daemon,
else `/run/virtuallte`. An exclusive `flock()` on `<base>/<name>.lock`, taken
before any socket is opened, keeps two daemons from sharing a name. See
[cli.md](cli.md#instances-and-selection).

## Forbidden lists

The UE keeps the forbidden PLMNs and tracking areas (TS 24.501 §5.3.13, §5.3.13A)
in memory. It does not register in a forbidden area, and learns its area from the
SIB1 of the gNB.

- Causes #11 and #73 forbid the PLMN; #12, #13 and #15 forbid the tracking area.
- Switching the radio off, or restarting the instance, clears the lists. Tracking
  areas are also cleared after 12 to 24 hours.
