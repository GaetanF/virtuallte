# IMS: registration, IPsec and SMS

VirtualLTE has a built-in IMS client. It opens a second PDU session on the
`ims` DNN, registers with the IMS core over SIP, and carries SMS and voice
calls. The host does not see this session, and no network interface is
created for it.

This page covers setup and everyday use. See also:

- [integration.md](integration.md#kamailio-ims-core) to connect an IMS core;
- [ims-voice.md](ims-voice.md) for voice calls;
- [ims-protocol.md](ims-protocol.md) for the exact protocol behaviour: timers,
  retries, SIP errors, IPsec security associations.

## Network requirements

- The subscriber has an `ims` DNN whose PDU session announces the address of a
  **P-CSCF** (PCO), in IPv4, IPv6 or both
  ([IPv4 and IPv6](integration.md#ipv4-and-ipv6)).
- The P-CSCF is reachable from that session over **UDP**, and the IMS core
  behind it knows the subscriber's private and public identities.
- For SMS, the core routes SIP `MESSAGE` requests to an IP-SM-GW or an SMSC.
- With `[ims] ipsec = required`, the P-CSCF must offer IPsec (TS 33.203,
  RFC 3329). With `disabled`, the default, it must not require it.
- The USIM state of the instance is ready ([usim.md](usim.md)): without it, no
  IMS challenge is answered.

## Configuration

IMS and SMS are on by default:

```ini
[ims]
enabled = true

[sms]
enabled = true
```

The other keys (identities, IPsec, AKA policy, service centre) are in
[configuration.md](configuration.md#ims). They are read at start.

```sh
vlte -i ue1 ims status        # registration, P-CSCF, identity, next attempt
vlte -i ue1 monitor           # follow the changes
```

To see the SIP messages, use `[pcap]`
([configuration.md](configuration.md#pcap)).

## Registration

The UE registers as soon as the IMS session is up, refreshes the registration
before it expires, and de-registers when the instance stops.

When a registration fails, the UE tries again by itself:

- the delay grows from about 30 seconds to 30 minutes, with a random part so
  that several instances do not retry together. A `Retry-After` from the network
  is honoured;
- if the network announced several P-CSCFs, IPv4 or IPv6, the next one is tried,
  in the order of the network;
- after repeated failures without an answer, the IMS session itself is released
  and set up again.

Without a cell, nothing is sent until the radio link is back. The data session
of the host is never affected.

### AKA algorithms

`[ims] aka_policy` chooses the authentication algorithms the UE answers:

| `aka_policy` | AKAv2-SHA-256 | AKAv1-MD5 | Plain Digest MD5 |
|---|---|---|---|
| `standard` (default) | yes | yes, with a warning in the log | no |
| `strict` | yes | no | no |
| `lab-legacy` | yes | yes, with a warning in the log | yes, with a warning in the log |

- `lab-legacy` is for lab cores that send a plain `MD5` challenge. It cannot be
  combined with IPsec.
- **Downgrade protection.** With IPsec, once the network has authenticated the
  UE with AKAv2, the UE no longer answers a weaker algorithm for that identity,
  even after a restart. `vlte usim aka-reset` forgets this, for example after a
  change of core.
- Before that first contact, or without IPsec, an attacker on the path can make
  `standard` use AKAv1. `strict` prevents it.

### Public user identity

Calls and SMS are sent from the public identity that the network returns in
`P-Associated-URI` when the UE registers. No phone number has to be configured.

- The first identity of the list is used, except the temporary one derived from
  the IMSI. `[ims] impu` selects another one, if the list has it.
- **If the network returns no usable identity, outgoing calls and SMS are
  refused**, and the log says `no public user identity from P-Associated-URI`.
  Incoming ones still work.
- `[sim] msisdn` is only shown to the host. IMS does not use it.

## IMS IPsec

`[ims] ipsec` has two modes:

- **`disabled`** (default): SIP travels in clear between the UE and the P-CSCF.
- **`required`**: after the first REGISTER, all SIP sent by the UE is protected
  by ESP. If the P-CSCF does not agree, the registration fails: there is no
  fallback to clear SIP.

Use `required` when the P-CSCF supports it. Only SIP is protected, not the audio
of calls.

| `ipsec_policy` | Algorithms offered |
|---|---|
| `standard` (default) | `aes-gcm-us` |
| `lab-compat` | the same, plus `aes-cbc` with `hmac-sha2-256-128` or `hmac-sha-1-96` |

Kamailio needs `lab-compat`. An offer without encryption (`ealg=null`) is always
refused.

The UE takes its protected ports from `[ims] ipsec_port_range`. IPsec runs inside
VirtualLTE: nothing is installed in the kernel of the host.

```sh
vlte -i ue1 ims ipsec status  # algorithms, ports and lifetime in use
vlte -i ue1 ims ipsec stats   # counters
```

A failed agreement gives its [reason](cli.md#ims). To decrypt a capture in
Wireshark, see [`vlte ims ipsec export`](cli.md#ims-ipsec-export).

## SMS

SMS go through MBIM, the AT port (`+CMGS`) or `vlte sms send`.

**Sending.** The result is known when the network confirms or refuses the
message, or after 45 seconds at most. Without a cell, sending fails at once and
the message is not kept for later. The recipient of the SIP request is
`[sms] smsc_psi` when set, else the service centre (`[sms] sca` or the one in the
message), else the destination number.

**Receiving.** The modem stores 8 messages, plus 15 waiting ones. When both are
full, new messages are refused with "memory capacity exceeded" and stay in the
network until some are deleted.

## Known limits

- **SMS over NAS** is not implemented.
- **A SIP message is at most 4096 bytes**, IP and ESP headers included, over UDP
  only. A larger one, or one sent over TCP, is lost: the request never gets an
  answer, and the log may show `IMS rx datagram dropped: oversize`.
- **After a full SMS store**, the network is not told when room comes back.
  Waiting messages arrive at its next attempt.
- **Waiting messages are kept in memory only**: the ones not yet stored are lost
  when the instance stops.
- **No SRTP and no dedicated QoS flow** for voice.
