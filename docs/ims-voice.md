# Voice calls

VirtualLTE makes and receives voice calls over IMS. A call can be controlled
with `vlte voice`, the AT port (`ATD`, `ATA`, `ATH`, `+CLCC`) or a vendor MBIM
service. Its audio goes to a program connected to a UNIX socket, or to a USB sound
card.

## Configuration

Voice is off by default and needs a working [IMS registration](ims.md).

```ini
[voice]
enabled=true
; optional
audio_socket=/run/virtuallte/ue1/audio.sock
audio_socket_mode=0660
```

## Making a call

```sh
vlte -i ue1 voice dial +12025550101 --wait
vlte -i ue1 voice monitor --auto-answer
vlte -i ue1 audio --tone 1000 --record call.wav
```

- One call at a time: a second incoming call gets a busy signal (486).
- The call is sent from the identity given by the network. Without one it is
  refused ([ims.md](ims.md#public-user-identity)).
- The codecs are G.711 A-law and µ-law. DTMF digits are sent as RFC 4733 events.
- The network may put the call on hold; VirtualLTE cannot.

## Audio routing

The audio goes to the client of the PCM socket if there is one, else to the
[USB sound card](usb.md#usb-audio-mbim-acm-audio) with the `mbim-acm-audio`
profile. It can change during a call. Without either, the call works but is
silent.

### PCM socket

A `SOCK_SEQPACKET` UNIX socket that carries 8 kHz mono PCM, for one client at a
time. `vlte-audio` is a client, and its source, `tools/python/vlte/audio.py`,
documents the messages.

Only root and the `virtuallte` group can open it. To let another account in:

```sh
sudo usermod -aG virtuallte ACCOUNT     # then log in again
```

## Tools

`vlte-voice` and `vlte-audio` are in the `virtuallte-tools` package.

- **`vlte-audio`** plays and records the audio of the socket. `vlte audio` is the
  same, with the socket of the instance:

  ```sh
  vlte-audio -s /run/virtuallte/ue1/audio.sock --echo
  vlte-audio -s /run/virtuallte/ue1/audio.sock --wav prompt-8k-mono.wav
  ```

- **`vlte-voice`** controls calls over MBIM, from the machine the modem is
  attached to. Stop ModemManager first, and run one command at a time.

  ```sh
  vlte-voice -d /dev/cdc-wdm0 dial +12025550101 --wait
  vlte-voice -d /dev/cdc-wdm0 shell
  ```

## Why a call ends

Silence never ends a call, whatever its duration. `vlte status` gives the reason
in `end_reason`, and a TS 24.008 cause or SIP status in `end_cause`.

| `end_reason` | Meaning | `end_cause` |
|---|---|---|
| `local` | Hung up or rejected on this side | 16, or 487, 603 before the answer |
| `remote` | Hung up by the other side | 16, or a SIP status before the answer |
| `not_established` | Never answered, or refused | SIP status |
| `pdu_released`, `new_ip` | The IMS session was lost or changed address | 38 |
| `flow_failed` | The P-CSCF stopped answering | 38 |
| `sa_gone` | The IPsec protection was lost | 38 |
| `dialog_timeout`, `dialog_408`, `dialog_481` | The other side lost the call | 408, 481 |
| `reg_rejected` | The network ended the registration | 31 |
| `stopped` | The instance stopped | 38 |

A short loss of the radio link does not end a call.

## MBIM voice service

This vendor service lets an MBIM host control calls. It exists only when voice is
enabled.

- UUID `4c0a7e3d-5b61-4f0e-9d2a-6b8f13c5e9a1`, CIDs 1 to 7. The messages are
  defined in `tools/python/vlte/` and `src/mbim_frontend/`.
- `DIAL` answers at once with the list of calls. Each change then sends a
  `CALL_LIST` indication with the complete list.
- A finished call stays in the list for 3 seconds, in state 6.

| Situation | Status |
|---|---|
| Voice disabled | `NO_DEVICE_SUPPORT` |
| Not registered with IMS | `NOT_REGISTERED` |
| Invalid number, unknown call, wrong state | `INVALID_PARAMETERS` |
| A call already exists | `BUSY` |

## Signalling

For reading a SIP trace:

- Numbers starting with `+` are called as `tel:` URIs, others as
  `sip:<number>@<realm>;user=phone`. Requests go through the `Service-Route`.
- The SDP offers PCMA, PCMU and `telephone-event`, with 20 ms packets. RTP uses
  port 40000 and up.
- Reliable provisional responses, session timers and re-INVITE are supported.

## Known limits

- G.711 only: a network that requires AMR or EVS refuses the call.
- No hold, call waiting or conference on the UE side.
- No SRTP, no dedicated QoS flow, no `precondition`.
- A 401 or 407 on an INVITE ends the call.
