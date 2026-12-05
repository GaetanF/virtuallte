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

1. Start the modem and attach to the lab core.
2. Start the capture (`[pcap]`) and watch the logs for the `ims` domain.
3. Expect:
   - `REGISTER` sent to the P-CSCF, then `401 Unauthorized` with
     `WWW-Authenticate`;
   - the AKA `Authorization` retry, then `200 OK` containing `Service-Route`;
   - `IMS: registered` (or the equivalent state log).

`REGISTER` currently requests the SMS service (`+g.3gpp.smsip`) only. MMTel,
P-Associated-URI and IMS security (IPsec/Sec-Agree) are out of scope for L0.

## 4. SMS mobile-originated (MO)

1. On the host, submit a PDU-mode SMS via MBIM (`SMS_SEND`).
2. The modem must **not** answer `COMMAND_DONE` immediately. It sends the SIP
   `MESSAGE` (`application/vnd.3gpp.sms`, RP-DATA with RP-MR = low byte of the
   MBIM message reference) and waits.
3. Expect in the logs:
   - `IMS SMS MESSAGE sent ref=<n>`;
   - on the network's RP-ACK: `IMS SMS RP-ACK mr=<n> matched=yes`, followed by
     `SMS_SEND completed ... status=0x00000000`;
   - on RP-ERROR: `IMS SMS RP-ERROR ... matched=yes`, and `COMMAND_DONE` with
     `MBIM_STATUS_FAILURE`;
   - on silence: `COMMAND_DONE` with `MBIM_STATUS_SMS_NETWORK_TIMEOUT`
     (`0x65`) after the 40 s relay timer (plus the core's 45 s safety net).

The `COMMAND_DONE` is delivered on the next `GET_ENCAPSULATED_RESPONSE`, not as
part of the `SEND_ENCAPSULATED_COMMAND` transfer.

## 5. SMS mobile-terminated (MT)

1. Send an SMS to the UE's MSISDN from the network side.
2. Expect the SIP `MESSAGE` to be acknowledged with `200 OK`, the RP-ACK
   (`0x02`, MS -> Network, echoing the RP-MR) to be sent back, and the PDU to be
   queued for the host.
3. `SMS_READ` / the unsolicited `SMS_READ` indication delivers the messages. The
   store holds at most `MBIM_SMS_STORE_MAX` messages; a full store is reported
   via `MESSAGE_STORE_STATUS` (`MESSAGE_STORE_FULL`) and new messages are
   rejected instead of overwriting unread ones.

## 6. Known limits (L0)

- **PJSIP/PJMEDIA PoC not yet executed**: the dependency is not installed in
  the development environment and there is no network access to build it. The
  SIP/RTP stack remains the current hand-written userspace path. Do not claim
  voice support until the PoC is green on both macOS and Linux.
- SMS over NAS is out of scope; only SMS over IMS is implemented.
- Dedicated QoS flows / QFI for voice are deferred until the gNB/RLS supports
  them.
