# Integration guide

How to connect VirtualLTE to a UERANSIM gNB, an Open5GS core and a Kamailio
IMS core, and how to use it as the modem of a Cuttlefish Android device. This
page covers what VirtualLTE needs from each of them; installing them is
described in their own documentation. The tested versions are in
[compatibility.md](compatibility.md).

```
 host or virtual device            VirtualLTE              network
 ┌──────────────────────┐  USB   ┌────────────┐  RLS/UDP  ┌─────┐   ┌─────────┐
 │ ModemManager,        │◄──────►│ virtuallte │◄─────────►│ gNB │◄─►│ Open5GS │
 │ RouterOS, Cuttlefish │  MBIM  │    @ue1    │   4997    └─────┘   └────┬────┘
 └──────────────────────┘   AT   └────────────┘                          │
                                       SIP, SMS, calls            ┌──────┴──────┐
                                 (inside the ims PDU session) ───►│ Kamailio IMS│
                                                                  └─────────────┘
```

Bring it up in this order, and check each step before the next: gNB and core,
5G registration, data, IMS registration, SMS and calls.

## UERANSIM gNB

VirtualLTE replaces the UE of UERANSIM (`nr-ue`) and connects to its gNB
(`nr-gnb`). Use the official release **v3.4.0**, without patches.

```ini
[ran]
gnb_address=192.0.2.10
gnb_port=4997
rls_version=3.4.0

[network]
mcc=001
mnc=01
slice_sst=1
```

- `gnb_address` is the address on which the gNB serves its radio link (RLS,
  UDP 4997), reachable from the VirtualLTE host. Open that port in both
  directions.
- `rls_version` must be the exact version of the gNB. With another one the gNB
  drops everything without a word, and the UE behaves as if there were no
  cell.
- `[network] mcc`/`mnc` is the PLMN of the gNB. The PLMN of the SIM comes from
  the IMSI; when they differ, the UE reports roaming.
- **Restart the gNB after a restart of the AMF.** UERANSIM does not set its NG
  connection up again: the UE still sees the cell, but its registrations get no
  answer.

Several instances can use one gNB.

## IPv4 and IPv6

The data and IMS sessions can each be IPv4, IPv6 or both. VirtualLTE has no
setting for it:

- the host chooses the type of the data session, with
  [MBIM](mbim.md#ipv4-and-ipv6) or [`AT+CGDCONT`](at-commands.md#cgdcont). When it
  does not choose, both families are requested;
- the IMS session always requests both;
- the network answers with the type it allows.

**The official UERANSIM gNB refuses any session that is not IPv4.** If the core
grants IPv4v6 or IPv6, the session never comes up. With that gNB, set the type of
**each DNN of the subscriber to IPv4** in the core. IPv6 needs a gNB that accepts
it: for UERANSIM, the change is proposed in
[pull request #802](https://github.com/aligungr/UERANSIM/pull/802).

The link between VirtualLTE and the gNB itself is IPv4.

## Open5GS

Create one subscriber per instance, and copy its identity to `[sim]`:

| Open5GS | VirtualLTE |
|---|---|
| IMSI | `[sim] imsi`, with `mnc_length` (2 or 3) |
| K | `[sim] key` |
| OPc | `[sim] opc` |
| OP, when the subscriber is defined with OP | `[sim] op`, instead of `opc` |
| slice SST | `[network] slice_sst` |
| data DNN | `[network] dnn` (`internet` by default) |

- **Security algorithms**: the UE supports NIA2 for integrity, and NEA0 and
  NEA2 for ciphering. The AMF must be allowed to select them.
- **SUCI**: the UE uses the null scheme. No home network key is needed.
- **Slice**: only an SST is sent, never an SD.
- **Session type**: set each DNN of the subscriber to IPv4 with the official
  UERANSIM gNB ([IPv4 and IPv6](#ipv4-and-ipv6)). For IPv6, the SMF and the UPF
  also need an IPv6 subnet for the DNN.
- **IMS**: the subscriber also needs a DNN named `ims`, whose SMF announces the
  address of the P-CSCF, of the same family as the session. Without IMS, set
  `[ims] enabled=false`.
- **SQN**: if the subscriber has been used before by another UE, VirtualLTE
  must know it. See [Setting up a USIM](usim.md#setting-up-a-usim).

Then check:

```sh
sudo vlte usim declare-new 001010000000001 confirm    # new secrets only
sudo systemctl enable --now virtuallte@ue1
vlte -i ue1 status                                    # registration, data, ims
```

## Kamailio IMS core

The UE registers with SIP over UDP through the P-CSCF announced for the `ims`
session. It needs a P-CSCF, an S-CSCF with the subscriber's private and public
identities, and for SMS an IP-SM-GW or SMSC that accepts SIP `MESSAGE` with
`application/vnd.3gpp.sms`.

- **Identities**: by default the UE uses the ones derived from the IMSI
  (TS 23.003), for example `001010000000001@ims.mnc001.mcc001.3gppnetwork.org`.
  `[ims] realm`, `impi` and `impu` override them.
- **P-Associated-URI**: the S-CSCF must return it in the `200 OK` with a public
  identity that is not barred. Calls and SMS are sent from it, and refused
  without it ([ims.md](ims.md#public-user-identity)).
- **Authentication**: `AKAv1-MD5` or `AKAv2-SHA-256`. A core that sends a plain
  `MD5` challenge needs `[ims] aka_policy = lab-legacy`, which cannot be
  combined with IPsec.
- **UDP only**: turn off the switch to TCP for large messages (`udp_mtu`,
  `udp_mtu_try_proto`). VirtualLTE handles the IP fragments that result.
- **Codecs**: calls use G.711 only, without `precondition`. A network that
  requires AMR refuses them.

### With IPsec

```ini
[ims]
ipsec=required
ipsec_policy=lab-compat
```

- Kamailio offers `hmac-sha-1-96` with `aes-cbc`: `lab-compat` is needed. The
  default policy, `standard`, accepts `aes-gcm-us` only.
- An offer without encryption (`ealg=null`) is refused, and there is no
  fallback to unprotected SIP.
- The `ims_ipsec_pcscf` module of Kamailio **6.1.6** loses the protected ports
  of a UE whose first REGISTER does not come from port 5060. VirtualLTE uses
  5062, so requests to the UE leave unprotected. The development branch of
  Kamailio has the fix.
- The firewall between the UE's IMS addresses and the P-CSCF must accept ESP
  (IP protocol 50) and the protected UDP ports of both sides
  (`[ims] ipsec_port_range` on the UE's side).

Follow the agreement with `vlte -i ue1 ims status` and
`vlte -i ue1 ims ipsec status`. A refusal gives its
[reason](cli.md#ims).

## Cuttlefish

A Cuttlefish device can use a VirtualLTE instance as its modem, for mobile
data, SMS and calls.

**Stock Cuttlefish cannot do this.** Its modem simulator has no MBIM backend.
You need a Cuttlefish build whose modem simulator can drive an MBIM device
and, for calls, whose WebRTC frontend can exchange audio with a PCM socket.
VirtualLTE provides the two interfaces such a build uses: the MBIM device, with
a [vendor voice service](ims-voice.md#mbim-voice-service), and the
[PCM socket](ims-voice.md#pcm-socket).

On the host that runs both:

1. Export the modem over USB/IP and attach it locally. Give each instance its
   own port:

   ```ini
   [usb]
   backend=usbip

   [usbip]
   port=3240
   auto_attach=true

   [voice]
   enabled=true
   audio_socket=/run/virtuallte/ue1/audio.sock
   ```

2. Keep ModemManager away from the modem: an MBIM node has one user at a time.
3. Give the account that runs Cuttlefish access to the audio socket, then open
   a new session for it:

   ```sh
   sudo usermod -aG virtuallte CUTTLEFISH_USER
   ```

4. Point the modem simulator at the MBIM node of the instance
   (`/dev/cdc-wdmN`), and its audio at `audio_socket`.

With several instances, the numbers of the `/dev/cdc-wdmN` nodes depend on the
order in which they are attached. Give each modem its own `[device] serial`: it
is the USB serial number, which a udev rule can match.

If Android shows no mobile data while the modem is registered, check whether it
reports roaming (`vlte -i ue1 status`): Android blocks data in roaming by
default. Set `[network]` to the PLMN of the SIM, or enable data roaming.

Reinstalling or resetting the Android device changes nothing on the
VirtualLTE side.

## Other hosts

Any host with an MBIM driver can use the modem: ModemManager on Linux, or a
RouterOS virtual machine to which the device is passed. See
[usb.md](usb.md) for the backends and [mbim.md](mbim.md) for what the host
sees.

## Troubleshooting

| Symptom | Where to look |
|---|---|
| The UE stays `searching`, no cell | `gnb_address`, UDP 4997, `rls_version`: a gNB of another version gives no sign |
| The cell is there, registration gets no answer | The gNB lost its connection to the AMF: restart the gNB |
| No Registration Request at all | `usim_state` in `vlte status`: [When the state is refused](usim.md#when-the-state-is-refused) |
| Registration rejected | `reject_cause` in `vlte status`, the AMF log: PLMN, slice, subscriber |
| Registered, but no session comes up | The type of the DNN in the core: IPv4 with the official gNB ([IPv4 and IPv6](#ipv4-and-ipv6)) |
| Data works, no IMS session | The type of the `ims` DNN, that the subscriber has it, the P-CSCF address in the SMF |
| IMS session up, not registered | `vlte ims status`; the P-CSCF is not reachable from the session, or the challenge is refused (`aka_policy`) |
| IMS registered, calls and SMS refused | No usable identity in `P-Associated-URI` |
| Calls connect without audio | The PCM socket and its group; RTP between the UE's IMS address and the media relay |

To see the SIP exchanged, switch on `[pcap]`
([configuration.md](configuration.md#pcap)).
