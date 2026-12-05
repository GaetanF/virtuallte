# L0 qualification: IMS REGISTER and SMS over IMS

This is the manual lab procedure for the L0 consolidation. It verifies the
behaviour that the code now guarantees; it is **not** a claim that the lab run
has already passed. Run it against a real Open5GS + Kamailio/P-CSCF + IP-SM-GW
setup before declaring L0 done.

## 1. Build and unit tests

```sh
make            # Linux only (raw-gadget headers)
make check      # host-independent unit tests
```

`make check` covers the SMS store, the RP-DATA/RP-ACK codec, the MO correlation
tracker, the config parser and the PCAP writer. The Linux-only tests (including
`mbim_core_queues_test`, which exercises the deferred `SMS_SEND` path through
`core.c`) run as part of the same target on Linux.

## 2. Configuration

```ini
[ims]
enabled = true

[sms]
enabled = true
transport = ims

[pcap]
# Optional: raw IPv4/IPv6 frames of the internal IMS PDU session.
enabled = true
path = /var/log/virtuallte-ims.pcap
```

The file is a standard libpcap capture with `DLT_RAW`: open it with Wireshark or
`tcpdump -r`. Direction is distinguishable from the IP addresses (UE local IP vs
P-CSCF).

## 3. IMS registration (IMS AKA)

Since L1 the SIP stack is PJSIP (`src/ims_service/ims_sip_engine.c`), carried
over the internal IMS PDU session by a custom transport (no host socket).

1. Start the modem and attach to the lab core.
2. Start the capture (`[pcap]`) and watch the logs for the `ims` domain.
3. Expect, all on one Call-ID with increasing CSeq:
   - `REGISTER` (`Expires: 600000`, `Contact: <sip:IMSI@ip:5062>;+g.3gpp.smsip`,
     empty `Authorization` carrying the IMPI), then `401 Unauthorized` with an
     `AKAv1-MD5` challenge;
   - the authorized `REGISTER` (`IMS SIP REGISTER (authorized) sent`), then
     `200 OK`: `IMS SIP REGISTER accepted (expires=N) as <public identity>`;
   - one `IMS Service-Route[i]` and `IMS P-Associated-URI[i]` log line per
     value received.
4. Requests outside the registration (`MESSAGE`) carry the Service-Route as
   `Route` headers and use the first SIP P-Associated-URI as `From`, unless
   `[ims] impu=` is configured.
5. Refresh: 600 s before expiry when the lifetime exceeds 1200 s, otherwise at
   half of it (`IMS SIP REGISTER refresh sent`). A failed refresh restarts an
   initial registration with exponential backoff (5 s up to 120 s).
6. Stopping the service sends `REGISTER` with `Expires: 0` and waits at most
   2 s for its `200 OK` (`IMS SIP de-registered`).

With `[voice] enabled = false` (default) the Contact advertises SMS only: no
`+g.3gpp.icsi-ref`. IMS security (IPsec/Sec-Agree) is out of scope.

## 4. SMS mobile-originated (MO)

1. On the host, submit a PDU-mode SMS via MBIM (`SMS_SEND`).
2. The modem must **not** answer `COMMAND_DONE` immediately. It sends the SIP
   `MESSAGE` (`application/vnd.3gpp.sms`, RP-DATA with RP-MR = low byte of the
   modem's internal send reference) and waits. The TPDU, TP-MR included, goes
   out as the host wrote it.
3. Expect in the logs:
   - `IMS SMS MESSAGE sent ref=<n>`;
   - on the network's RP-ACK: `IMS SMS RP-ACK mr=<n> matched=yes`, followed by
     `SMS_SEND completed ... tp_mr=<m> status=0x00000000`; the `COMMAND_DONE`
     carries `MBIM_SMS_SEND_INFO` (4 bytes, MessageReference = the TP-MR of
     the submitted TPDU, UINT32 LE), as `+CMGS: <mr>` does on the AT port;
   - on RP-ERROR: `IMS SMS RP-ERROR ... matched=yes`, and `COMMAND_DONE` with
     `MBIM_STATUS_FAILURE`;
   - on silence: `COMMAND_DONE` with `MBIM_STATUS_SMS_NETWORK_TIMEOUT`
     (`0x65`) after the 40 s relay timer (plus the core's 45 s safety net).
   An SMS-COMMAND (TP-MTI 2) takes the same path and reports its own TP-MR;
   it is addressed to the SC only (`smsc_psi`, else `tel:<SCA>`), never to
   its TP-DA, so it needs one of the two. Any other TP-MTI is refused.
   A `tel:` Request-URI is routed through the Service-Route of the
   registration: without one (and without `smsc_psi`) the MESSAGE cannot
   leave and `SMS_SEND` fails. The AT port has no `+CMGC`.
   Failures carry no InformationBuffer. `mbim_sms_send_libmbim_test` checks
   these replies with libmbim's parser; `make check` builds it only where
   `pkg-config mbim-glib` finds the development package.

The `COMMAND_DONE` is delivered on the next `GET_ENCAPSULATED_RESPONSE`, not as
part of the `SEND_ENCAPSULATED_COMMAND` transfer.

## 5. SMS mobile-terminated (MT)

1. Send an SMS to the UE's MSISDN from the network side.
2. Expect the SIP `MESSAGE` to be acknowledged with `200 OK` (the request
   arrived), then the RP answer in a new `MESSAGE` to the SC: RP-ACK (`0x02`,
   echoing the RP-MR) once the UE has accepted the PDU for the host.
3. `SMS_READ` / the unsolicited `SMS_READ` indication delivers the messages (and
   AT `+CMTI` / `+CMGL`). The store holds at most `MBIM_SMS_STORE_MAX` (8)
   messages and never overwrites unread ones; a full store holds newer
   messages in the UE's internal queue (15) until the host deletes one.
4. Saturation (store and queue full): the SMS still gets `200 OK`, then
   RP-ERROR (`0x04`) with RP-Cause 22 "memory capacity exceeded" and TP-FCS
   0xD3; the SC keeps it. A retransmission is evaluated again (RP-ACK once
   there is room); the retransmission of an SMS already accepted is RP-ACKed
   again and not delivered twice. Log: `IMS SMS MT refused: RP-ERROR cause 22`.

## 6. Known limits

- After an RP-ERROR cause 22 the UE does not send RP-SMMA (memory available,
  TS 24.011 §7.3.2) when room comes back: SMMA over IMS is not implemented.
  The SC delivers the waiting messages on its own retry schedule, which on
  some networks is only after the next registration, so delivery can be
  delayed, not lost. The internal queue lives in memory only: SMS accepted
  but not yet stored are lost if VirtualLTE stops (no persistence).

- SMS over NAS is out of scope; only SMS over IMS is implemented.
- IMS security agreement (IPsec, Sec-Agree), SRTP and dedicated QoS flows /
  QFI for voice are out of scope.
- The PJSIP/PJMEDIA PoC (`poc/pjsip/`) is GO on macOS and Linux; the lab
  qualification of this document is still to be played on the network.
