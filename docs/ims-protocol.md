# IMS protocol behaviour

For developers and for anyone reading a SIP trace: what the UE sends, when it
retries, and how it handles IPsec. To set IMS up, read [ims.md](ims.md).

## Registration

1. `REGISTER` with `Expires: 600000`, a Contact on port 5062 with
   `+g.3gpp.smsip`, and the temporary identity `sip:<IMSI>@<home domain>` (or
   `[ims] impu`) in `From` and `To`.
2. `401` with one or more AKA challenges. The first one that the UE supports and
   `aka_policy` allows is answered, in the order of the network.
3. `REGISTER` with the response, then `200 OK`. Its `Service-Route` and
   `P-Associated-URI` are used for later requests.

The challenge is checked against the [USIM state](usim.md), shared with 5G
authentication:

| Challenge | Answer |
|---|---|
| Wrong MAC | `REGISTER` with an empty `response` |
| Sequence number out of range | Resynchronisation, `REGISTER` with `auts` |
| RAND already accepted | None, the attempt ends |
| Valid | Recorded on disk, then answered |

A P-CSCF should remove `ck` and `ik` from the 401 (TS 33.203 §7.1). If they are
present, the UE ignores them and logs a warning.

## Refresh and expiry

- The registration is refreshed 600 s before it expires, or at half of its
  lifetime when this is 1200 s or less. `[ims] max_refresh_interval_s` can bring
  the refresh forward.
- Without a cell, a refresh waits and leaves 0 to 2 s after the link returns. In
  5GMM-IDLE, it triggers a service request.
- Stopping the instance sends `REGISTER` with `Expires: 0` and waits 2 s at most.

## Failures

After *n* failures in a row, the UE waits between 50 % and 100 % of
min(1800 s, 30 s × 2ⁿ) (RFC 5626 §4.5). A longer `Retry-After` is honoured.

| Event | What the UE does |
|---|---|
| No answer to the initial REGISTER (Timer F, 32 s) | Next P-CSCF at once, or the retry delay when all were tried |
| No answer to a refresh | Registration lost, calls end; new registration as above |
| 403, 408, 500, 504 to a refresh | New registration at once; the current one stays in use until it is replaced or expires |
| 503 with `Retry-After` ≤ 32 s to a refresh | Refresh repeated once after that time |
| 503 with a longer `Retry-After` | That P-CSCF is avoided for that time |
| 305 | `Contact` ignored; another P-CSCF, or the retry delay |
| 423 | Repeated at once with `Min-Expires` |
| New address on the IMS session | Calls end; new registration |

### Recovery levels

`vlte ims status` shows how far recovery has gone:

| Level | Meaning |
|---|---|
| `none` | No failure |
| `N1` | The registration is retried |
| `N2` | Another P-CSCF is tried |
| `N3` | All P-CSCFs failed; the UE checks the IMS session |
| `N4` | The IMS session is released and set up again |

`N4` needs two full rounds and at least three failures. It waits for a call in
progress to end, and is spaced by a delay of 1 to 30 minutes. It never touches
the registration of the UE in 5G, nor the data session.

If the IMS session itself cannot be established, the UE pauses, then starts again
after 30 minutes, 60 minutes, then every 120 minutes. Switching the radio off and
on restarts at once.

## Registration events

After each new registration the UE subscribes to its `reg` event (RFC 3680), to
learn when the network ends it. A refused subscription does not affect the
registration; an unanswered one counts as a failure of the P-CSCF.

| Event for our contact | What the UE does |
|---|---|
| `deactivated` | Registers again at once; calls are kept |
| `rejected` | Ends the calls; next attempt after 15 to 30 minutes |
| `unregistered` | Next attempt after 15 to 30 minutes |
| `probation` | Next attempt after `retry-after` |
| `expired` | Next attempt after the retry delay |
| `shortened` | Refreshes sooner |

## IPsec

With `[ims] ipsec = required` (TS 33.203, RFC 3329):

1. Each REGISTER offers the algorithms of `ipsec_policy` in `Security-Client`.
   Only the first one leaves unprotected.
2. The UE picks the offer of `Security-Server` with the highest `q`, derives the
   keys from the AKA challenge and creates a temporary set of four security
   associations, valid for 64 s.
3. The authenticated REGISTER leaves on that set, with `Security-Verify`.
4. The `200 OK` must arrive on the same set, which then becomes the set in use.
   An unprotected `200 OK` is refused.

The set lives as long as the registration, plus 30 s.

**Ports.** The UE's server port is chosen once and kept across refreshes. Its
client port and SPIs change with each offer. Requests and responses both go from
the UE's client port to the P-CSCF's server port.

**Renewal.** After a re-authentication, new requests use the new set. Transactions
already started finish on the old one, which is then deleted.

**Loss.** When the set in use disappears without a replacement, calls end with
`sa_gone`. No message is ever sent in clear instead.

## SMS

An outgoing SMS is a SIP `MESSAGE` (`application/vnd.3gpp.sms`) that carries
RP-DATA, and completes with the RP-ACK or RP-ERROR of the network, or after 40 s.

An incoming `MESSAGE` gets `200 OK`, then a separate `MESSAGE` with an RP-ACK, or
an RP-ERROR with cause 22 when the store is full. A repeated message is
acknowledged again but not delivered twice. RP-SMMA is not implemented.

## IP fragments

Fragments of the IMS session are reassembled before UDP and ESP, and datagrams
larger than the MTU are fragmented after ESP. The MTU is 1500, or less in IPv6
when the router announces it, but never under 1280. For each family, at most 16
datagrams of 8192 bytes are reassembled at a time, for 60 s each. Overlapping
IPv6 fragments discard the datagram (RFC 5722). The data session of the host is
not concerned.
