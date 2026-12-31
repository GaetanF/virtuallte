# MBIM behaviour

What an MBIM host (ModemManager, RouterOS, Android, `mbimcli`) sees. Voice calls
are described in [ims-voice.md](ims-voice.md#mbim-voice-service).

## SIM identity

`SUBSCRIBER_READY_STATUS` gives the IMSI, the ICCID and, if configured, the number
of `[sim] msisdn`. The number that the IMS network assigns is not reported there.
Without a SIM (`sim_present=false`), the status is `SIM_NOT_INSERTED`.

The identity is read when the instance starts.

## Home, serving and registered PLMN

| PLMN | Comes from | Used for |
|---|---|---|
| Home | `[sim] imsi` and `mnc_length` | The SUCI, the IMS domain, `HOME_PROVIDER` |
| Serving | `[network] mcc` and `mnc` | Registration and 5G authentication |
| Registered | The serving PLMN, once registered | `REGISTER_STATE`, `+COPS`, `vlte status` |

For example, IMSI `001011234567890` with `mnc_length=2` has the home PLMN 001/01
and the IMS domain `ims.mnc001.mcc001.3gppnetwork.org`.

**When the registered PLMN is not the home PLMN, the modem reports roaming.**
Android then blocks mobile data by default. Set `[network]` to the PLMN of the
SIM, or enable data roaming.

There is no PLMN selection, equivalent PLMN list or provider list.

## Data session

The modem has one data session, on `[network] dnn` by default, and opens it by
itself after registration. The session used for IMS is hidden from the host.

| Host request | Answer |
|---|---|
| `CONNECT` activate, session already up | `ACTIVATED` at once |
| `CONNECT` activate, session down | When the session is up, or a failure with the 5GSM cause; 55 s at most |
| `CONNECT` activate, radio off | `RADIO_POWER_OFF` |
| `CONNECT` activate, other DNN or session ID already in use | `MAX_ACTIVATED_CONTEXTS` |
| `CONNECT` while another one is in progress | `BUSY` |
| `CONNECT` deactivate | When the session is released |
| `CONNECT` with the DNN `ims` | `INVALID_ACCESS_STRING` |

Deactivating closes the data session only. The modem stays registered, and SMS
and calls still work.

### IPv4 and IPv6

`CONNECT` asks for the IP type of the host: IPv4, IPv6 or both. With the type
"default", both are requested. The network chooses, and the answer gives the type
it selected. If the network does not allow the type of a host that asked for one
family only, `CONNECT` fails.

`IP_CONFIGURATION` gives the address, gateway, DNS and MTU of each family. The IPv6
address is a /64. With both families, the session is announced at once and the IPv6
address may follow a moment later.

### No automatic recovery for the MBIM host

When a session opened by `CONNECT` ends, the host gets one `CONNECT` indication,
Deactivated, with the 5GSM cause. The modem does not open it again: the host sends
a new `CONNECT`, as ModemManager does. `[data] auto_reconnect` applies only to
sessions opened by the modem itself, AT or `vlte`.

A short loss of the radio link does not end the session, and nothing is reported.

If `AT+CGACT=1` or `vlte data connect` is used after the `CONNECT`, that interface
takes over the session and its rules apply.

### Radio off

The host receives, in this order: `RADIO_STATE`, `REGISTER_STATE`,
`PACKET_SERVICE` detached, `CONNECT` deactivated. After the radio is back on, the
modem registers and IMS returns, but the host must send a new `CONNECT`.

## What the host sees

| State of the UE | `REGISTER_STATE` | `PACKET_SERVICE` | `CONNECT` | `+C5GREG` |
|---|---|---|---|---|
| Registered | Home or Roaming | Attached | As the session | 1 or 5 |
| Registered, no cell | Searching | Attached | Activated | 2 |
| Looking for a network | Searching | Detached | Deactivated | 2 |
| Not registered, idle | Deregistered | Detached | Deactivated | 0 |
| Refused by the network | Denied, with the 5GMM cause | Detached | Deactivated | 3 |
| Radio off | Deregistered | Detached | Deactivated | 0 |

After a permanent refusal (Denied), switch the radio off and on to try again.

## SMS

MBIM, AT and `vlte` share one store of 8 messages, with the same indexes. Unread
messages are never overwritten; new ones wait until there is room.

- **`SMS_SEND`** (PDU mode only) answers when the network does: success with the
  message reference, `FAILURE`, or `SMS_NETWORK_TIMEOUT` after 40 s.
- **`SMS_READ`** and its indication deliver incoming messages.
- **`SMS_CONFIGURATION`** reads and changes the service centre address. It is added
  to the messages sent without one, which changes how they are routed
  ([ims.md](ims.md#sms)).

## Known limits

- The data class is reported as LTE, for compatibility with hosts, although the
  modem uses 5G.
- A registered modem without a cell reads Searching, Attached and Activated at the
  same time. Some hosts show it as offline.
- Only `SUBSCRIBER_READY_STATUS` and `RADIO_STATE` indications follow
  `DEVICE_SERVICE_SUBSCRIBE_LIST`.
- `VISIBLE_PROVIDERS`, `PREFERRED_PROVIDERS` and `SIGNAL_STATE` answer with
  success and no data.
