# IMS voice (MMTel)

VirtualLTE places and receives IMS voice calls over its internal IMS PDU
session. The host controls calls through a vendor MBIM service and exchanges
call audio as PCM over a UNIX socket. Both follow the Cuttlefish contract
`virtuallte_voice_contract.md` v1 (android-cuttlefish,
`base/cvd/cuttlefish/host/commands/modem_simulator/doc/`). Nothing in
VirtualLTE depends on Cuttlefish: the contract is the interface, and
`tools/vlte-voice` and `tools/vlte-audio` drive it on any Linux host.

Voice is **off by default**. With `[voice] enabled=false`, nothing changes:
- REGISTER advertises SMS only;
- DEVICE_SERVICES is byte-identical to before (checked by `mbim_voice_test`);
- commands on the voice UUID answer `NO_DEVICE_SUPPORT`.

## Configuration

```ini
; voice needs IMS
[ims]
enabled=true

[voice]
enabled=true
; optional, absolute path
audio_socket=/run/virtuallte/ue1/audio.sock
; optional, default 0660
audio_socket_mode=0660
```

Comments must sit on their own line (`;` or `#`): the loader does not strip
trailing comments.

The socket is created at startup, with every missing directory (0755).
Give each instance its own directory. Without `audio_socket`, calls still
run, but nobody hears them.

`audio_socket_mode` sets the socket permission bits (octal, default `0660`).
The client must be able to write to the socket: run it as VirtualLTE's user
or group, or use `0666` to allow any local user. The owner always keeps
read/write; other values fail config validation. Note: the Cuttlefish
contract text says "0666"; with the 0660 default, give the Cuttlefish user
VirtualLTE's group, or set `0666` explicitly.

## Signalling

The stack is pjsip-ua (INVITE sessions, 100rel, session timers) on the
existing PJSIP engine and custom transport. Every SIP and RTP packet travels
over the IMS PDU; no host socket is used.

- **REGISTER**, when voice is on:
  - Contact gets `+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`;
  - `Allow` lists INVITE, ACK, CANCEL, BYE, UPDATE, PRACK, MESSAGE and OPTIONS.
- **MO call**:
  - INVITE goes to `tel:+E164` for `+` numbers, otherwise to
    `sip:<digits>@<realm>;user=phone`, with `#` escaped.
  - The route set is pre-loaded: the P-CSCF, then the Service-Route learnt at
    REGISTER.
  - Headers set: From = asserted public identity (P-Associated-URI),
    `P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel`, and
    `Accept-Contact` with the MMTel ICSI.
  - Responses: 180/183 → alerting; 2xx → active, ACK sent; ≥300 → released
    with EndCause = the SIP status.
- **MT call**:
  - An out-of-dialog INVITE is checked against our codecs, then answered 180;
    the call shows as incoming.
  - ANSWER sends 200 with the SDP answer. HANGUP while incoming sends 603.
  - A second INVITE gets 486 (one call at a time). An INVITE while not
    registered gets 480.
- **Ending a call**:
  - HANGUP sends CANCEL (MO, before 2xx) or BYE. A remote BYE is answered 200.
  - EndCause is 16 (normal clearing) once a call was active, otherwise the
    final SIP status.
- **In-dialog re-INVITE or UPDATE**, e.g. a session refresh:
  - with SDP: answered from our capabilities, and the stream restarts on the
    negotiated media;
  - without SDP: we offer again.
- **IMS PDU lost**: calls end locally with EndCause 38. Media stops first,
  and nothing is sent.
- **Service stop**: BYE/CANCEL go out first, then de-REGISTER, all within the
  2 s stop bound.

## Media

- **SDP offer/answer**: `m=audio <port> RTP/AVP 8 0 101`, i.e. PCMA (preferred),
  PCMU and `telephone-event/8000`, with ptime 20.
- **RTP/RTCP**: port 40000 + 2×slot, demultiplexed by destination port out of
  the IMS PDU datagrams.
- **Media clock**: the IMS worker runs a 20 ms clock on absolute deadlines.
  Each period moves one frame both ways:
  - pjmedia stream (jitter buffer, PLC) → one 160-sample PCM frame → audio
    socket;
  - socket uplink frame → stream (silence when muted or when there is no
    frame).
- **DTMF**: RFC 4733 events. DurationMs 0 means the default, 200 ms (PJMEDIA_DTMF_DURATION_MSEC).
- **Audio socket**: one client at a time; a reconnect replaces the old client.
  START is sent when a call becomes active, and again on reconnect. STOP is
  sent at release. Only `Format 1` (8 kHz) is offered: G.711 is narrowband.

## MBIM voice service

UUID `4c0a7e3d-5b61-4f0e-9d2a-6b8f13c5e9a1`, CIDs 1–7 (contract §2).

- DIAL answers once the INVITE is queued, with a CALL_LIST that already holds
  the new call in the dialing state.
- Every change of the call list triggers a CALL_LIST indication:
  - the list is always complete;
  - a released call stays listed in state 6 for 3 s;
  - changes that happen while the indication queue is full coalesce into one
    indication.
- Error statuses:

  | Condition | MBIM status |
  |---|---|
  | voice off | NO_DEVICE_SUPPORT |
  | not IMS-registered | NOT_REGISTERED |
  | bad number, unknown call, wrong state | INVALID_PARAMETERS |
  | a call exists | BUSY |

## Testing on Linux, without Cuttlefish

The two tools live in the source tree (`tools/`, Python 3, no dependencies).
They are not installed by the Debian package.

With the gadget running and its MBIM node visible on the host (stop
ModemManager, or point it at another node):

```sh
tools/vlte-voice -d /dev/cdc-wdm0 caps
tools/vlte-voice dial +33611223344 --wait         # outgoing call, follow states
tools/vlte-voice monitor --auto-answer            # or: answer incoming calls
tools/vlte-voice shell                            # one session, see below

tools/vlte-audio -s /run/virtuallte/ue1/audio.sock --tone 1000 --record call.wav
tools/vlte-audio -s /run/virtuallte/ue1/audio.sock --echo   # remote hears itself
tools/vlte-audio -s /run/virtuallte/ue1/audio.sock --wav prompt-8k-mono.wav
```

Each one-shot command opens and closes its own MBIM session; never run two
at once (the second OPEN resets the function). To act on a call while
following it, use `vlte-voice shell`: `dial`, `answer`, `hangup`, `dtmf`,
`mute`, `radio on|off`, `wait STATE`, `sleep`, `list`, interactively or from
a script on stdin.

`[pcap] enabled=true` captures the SIP and RTP of the IMS PDU for Wireshark.

Automated tests (`make check`):

| Test | Covers |
|---|---|
| `ims_media_test` | PJMEDIA loopback: PCMA tone, RFC 4733 DTMF, SDP negotiation |
| `ims_call_flow_test` | fake P-CSCF: MO, MT, busy, reject, CANCEL (local, before any 1xx, and remote), failure, re-INVITE refresh, PDU loss (active, alerting, incoming) and PDU down/up bounce, BYE before de-REGISTER, voice off (405), no PJSIP pool growth over repeated calls; on Linux also the audio socket end to end (START/STOP, downlink tone, uplink to RTP, mute, client reconnect mid-call) |
| `ims_call_util_test` | number syntax, Request-URI, caller number; call-list equality ignores padding (CALL_LIST indications only on real changes) |
| `ue_autonomous_integration_test` | radio off/on twice: IMS PDU dropped and restored |
| `voice_audio_test` | audio packet codec; socket server on Linux |
| `mbim_core_queues_test` | core: one CALL_LIST indication per list change and none otherwise, pending across a full queue, dropped on MBIM reset (Linux) |
| `mbim_voice_test` | CALL_LIST encoding against the Cuttlefish decoder rules, commands and statuses, DEVICE_SERVICES golden copy |

Against a Cuttlefish checkout (not part of `make check`), `tools/check-cuttlefish-contract.sh /path/to/android-cuttlefish` compiles the
real Cuttlefish voice codec and audio header helpers with our C code and
cross-checks the bytes both ways. The lab procedure is in
[voice-qualification.md](voice-qualification.md).

## Known limits (v1)

- **No hold, swap, conference or call waiting.** A second incoming call is
  refused with 486.
- **Authentication on INVITE**: a 401/407 ends the call. IMS networks
  authenticate at REGISTER, so INVITE challenges are not expected.
- **Out of scope**: no IPsec (Sec-Agree), SRTP, dedicated QoS bearer or
  preconditions; no EVS/AMR, G.711 only. Networks that require AMR will
  answer 488.
- **Not yet qualified on a real network**: see
  [voice-qualification.md](voice-qualification.md).
