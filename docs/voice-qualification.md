# Voice qualification: Open5GS/Kamailio, then Cuttlefish

Short lab procedure for IMS voice. It assumes the IMS registration and SMS
checks of [ims-qualification.md](ims-qualification.md) pass. Nothing below
has been run on the lab yet: this document says what to run and what
passes.

Scope: one G.711 call at a time, over the internal IMS PDU, without IPsec,
SRTP, preconditions or a dedicated QoS flow. If the network demands any of
these, the run stops there. That is a known limit (see
[ims-voice.md](ims-voice.md)), not a regression.

## 0. Prerequisites

- **Lab**: Open5GS 5GC, with the `ims` DNN handing out a P-CSCF address
  (PCO). Kamailio P/I/S-CSCF and the HSS/PyHSS subscriber hold the
  VirtualLTE IMPI/IMPU and an MMTel profile.
  - In the lab's P-CSCF, turn off IPsec/Sec-Agree for this UE and accept
    G.711 (PCMA/PCMU).
  - There are no preconditions (`Require: precondition` must not be
    mandatory).
- **Peer**: a second party that can call and be called, e.g. a SIP softphone
  registered on the same IMS, or a second VirtualLTE instance.
- **VirtualLTE**: the build under test (record `git describe --always
  --dirty` or `dpkg -s virtuallte | grep Version`), with this configuration
  (comments on their own line: the loader does not strip trailing ones):

  ```ini
  [ims]
  enabled = true
  [voice]
  enabled = true
  audio_socket = /run/virtuallte/ue1/audio.sock
  ; 0666 if the audio client runs as another user
  audio_socket_mode = 0660
  [pcap]
  enabled = true
  path = /var/log/virtuallte/ue1-ims.pcap
  [logging]
  level = info
  ```

- **Host**: Linux with the gadget's MBIM node (`/dev/cdc-wdm0`). Stop
  ModemManager, or point it at another node: `vlte-voice` needs the node for
  itself. The tools come from the source tree (`tools/vlte-voice`,
  `tools/vlte-audio`, Python 3).
- **One MBIM client at a time.** Each one-shot `vlte-voice` command opens
  and closes its own MBIM session, and a second OPEN resets the function
  under the first. Never run two `vlte-voice` at once: drive each case from
  a single `vlte-voice shell`, which keeps one session, prints every
  CALL_LIST indication and also switches the radio (`radio off|on`).
- **Before the lab**, check the contract against the Cuttlefish checkout you
  will use:

  ```sh
  tools/check-cuttlefish-contract.sh /path/to/android-cuttlefish
  ```

  It must print `cuttlefish contract: OK`.

## 1. Bring-up

```sh
tools/vlte-voice caps     # expect: voice contract v1, audio formats 0x1 pcm8k
tools/vlte-voice list     # expect: no calls
```

Pass criteria:
- the log shows `IMS SIP REGISTER accepted`;
- in the PCAP, the REGISTER Contact carries
  `+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`;
- `caps` answers as above (with voice off it fails with NO_DEVICE_SUPPORT).

## 2. Test cases

Terminal A plays and records the audio for each case; terminal B holds the
only MBIM session:

```sh
# A
tools/vlte-audio -s /run/virtuallte/ue1/audio.sock --tone 1000 --record /tmp/v-$CASE.wav
# B
tools/vlte-voice shell            # add --auto-answer for V2
```

In the shell, `wait STATE [ID] [SECONDS]` blocks until a call reaches
`active`, `alerting`, `incoming`, `released`, and so on. A case can also be
a script: `tools/vlte-voice shell < v1.txt` stops at the first error.
`<id>` is the CallId that `dial` prints, or that an indication shows.

| # | Shell commands (terminal B) | Pass when |
|---|---|---|
| V1 | `dial <peer>`, `wait active`; the peer answers; after 20 s `hangup` | states dialing → alerting → active → released, cause 16; terminal A shows START, ~50 frames/s, peak rms > 0 when the peer speaks; the peer hears 1 kHz |
| V2 | (`--auto-answer`) the peer calls, then hangs up | incoming (number = the peer's MSISDN) → active → released, cause 16; audio both ways |
| V3 | `dial <peer>`; the peer rejects (busy) | released, cause = the SIP status (486 or 603) |
| V4 | `dial <peer>`, `wait alerting`, `hangup` | CANCEL then 487 in the PCAP; released, cause 487 |
| V5 | the peer calls; `wait incoming`, `hangup` | 603 in the PCAP; the peer sees the rejection |
| V6 | in a call: `dtmf <id> 123#` | four RFC 4733 events (PT 101) in the PCAP; the peer detects 1 2 3 # |
| V7 | in a call: `mute on`, 5 s, `mute off` | while muted, uplink RTP keeps flowing with silence; the peer hears the tone again after `off` |
| V8 | in a call: stop terminal A for 5 s, then start it again | the call stays active; START is sent again on reconnect; frames resume |
| V9 | a call longer than the session timer (Session-Expires) | the re-INVITE/UPDATE is answered 200 with SDP; the call stays up |
| V10 | in a call: `radio off`, `wait released`, `radio on`; once registered, V1 again | released, cause 38; no SIP sent after the loss; new REGISTER after radio on; the new call works |
| V11 | during V1, the peer side places a second call to the UE | 486 to the second INVITE; the first call goes on |

For every case, also check in the shell:
- one CALL_LIST indication per state change, and none while idle;
- the call leaves the list about 3 s after the release.

## 3. PCAP review

Open the `[pcap]` file in Wireshark (`DLT_RAW`; use *Telephony → VoIP
Calls*, then *RTP → RTP Streams*):

- **SIP**:
  - INVITE to `tel:+…` (or `sip:…;user=phone`);
  - `Route` = P-CSCF, then the Service-Route;
  - `P-Preferred-Service` with the MMTel ICSI;
  - From = the P-Associated-URI;
  - 100rel (PRACK) when the network asks for it;
  - ACK after 200.
- **SDP**: offer `RTP/AVP 8 0 101`, ptime 20; the answer selects 8 or 0.
- **RTP**:
  - RTP from the UE on port 40000 + 2 × slot (40000 for the first call; a
    call placed within 3 s of a release may take the next slot);
  - 50 pkt/s each way;
  - Wireshark stream analysis shows no sequence errors on the UE side;
  - the max delta stays near 20 ms on the UE side, given the worker's 20 ms
    clock.
- **Teardown**: BYE/200, or CANCEL/487. After V10, there is nothing between
  the radio-off and the new REGISTER.

Keep the PCAP, the VirtualLTE log at `info` and the `vlte-audio` recordings
for each case.

## 4. Cuttlefish

Once the Linux runs pass, replace the tools with Cuttlefish:

1. Point the modem simulator's MBIM backend at the gadget node, and the
   WebRTC frontend's modem audio at `audio_socket`.
2. Permissions: with `0660`, the Cuttlefish user must belong to the socket's
   group (VirtualLTE's group), or use `0666`.
   - Symptom of a wrong setting: the frontend logs
     `Waiting for VirtualLTE audio at <path>: <error>` once (EACCES), then
     retries every second without `VirtualLTE audio connected`.
3. Repeat V1, V2, V6, V7 and V8 from the Android dialer.
   - V7 is Android's mute button.
   - V8 is a frontend restart during a call.

Pass criteria:
- the dialer shows the states, and the in-call UI follows CALL_LIST;
- audio flows both ways in the WebRTC client;
- no `Invalid modem audio packet` in the frontend log.

## 5. Report

For each case, record:
- pass/fail;
- the VirtualLTE version, plus the Open5GS, Kamailio and Cuttlefish
  revisions;
- the relevant SIP responses;
- links to the PCAP and the log.

A failure caused by an out-of-scope feature, such as AMR-only peers (488),
mandatory preconditions or Sec-Agree, is recorded as "not supported (v1)".
