# Control socket protocol

`vlte` talks to each instance through a UNIX socket,
`/run/virtuallte/<instance>/control.sock`. This page is for programs that use the
socket directly. In most cases, `vlte --json` is simpler ([cli.md](cli.md)).

## Messages

The socket is a UTF-8 `SOCK_STREAM`, with one message per line.

```console
$ socat - UNIX-CONNECT:/run/virtuallte/ue1/control.sock
{"event":"hello","proto":1,"instance":"ue1","pid":4242,"version":"0.3.2","config":"/etc/virtuallte/ue1.conf"}
1 radio on
{"id":"1","ok":true,"result":{}}
2 voice dial 123
{"id":"2","ok":false,"error":{"code":"not_registered","message":"IMS is not registered"}}
```

- **Request**: `<id> <verb> [arguments]`. The client chooses the `id`
  (`[A-Za-z0-9_-]{1,16}`). Arguments are separated by one space. In
  `sms send NUMBER TEXT`, the text is the rest of the line, with `\\` and `\n` as
  escapes.
- **Answer**: `result` or `error`. Match it by `id`: some errors overtake earlier
  answers.
- **New fields** may be added to any message. Ignore the ones you do not know.

Error codes: `bad_request`, `unknown_command`, `invalid`, `too_long`,
`overloaded`, `busy`, `owned`, `not_supported`, `not_registered`, `not_found`,
`timeout`, `failure`, `permission_denied`, `refused`.

## Verbs

| Verb | Arguments |
|---|---|
| `status`, `stats`, `subscribe` | |
| `radio`, `data`, `attach` | `on` or `off` |
| `data connect` | `[APN]` |
| `data disconnect` | `[force]` |
| `voice list` | |
| `voice dial` | `NUMBER` |
| `voice answer`, `voice hangup` | `[ID]` |
| `voice dtmf` | `ID DIGIT [MS]`, one digit |
| `voice mute` | `on` or `off` |
| `sms list` | |
| `sms read`, `sms delete` | `INDEX` |
| `sms send` | `NUMBER TEXT` |
| `ims status`, `ims ipsec status`, `ims ipsec stats` | |
| `ims ipsec export` | `wireshark` |
| `diag crypto` | `on`, `off` or `status` |
| `usim status`, `usim aka-reset`, `usim recover` | see [cli.md](cli.md#usim) |

The behaviour of each is described in [cli.md](cli.md#commands).

## Events

`subscribe` returns a full `status` with a `seq` number, then the daemon sends
`{"event":"<kind>","seq":N,"data":{…}}` at each change:

| Kind | Data |
|---|---|
| `state` | The sections of `status` that changed: radio, registration, data, IMS |
| `calls` | The full list of calls |
| `sms` | `{"index":N}` of a new message |
| `usim` | The state of the USIM |
| `ims` | One change, named by `type` |

Types of `ims` events:

| Type | Fields |
|---|---|
| `ims_registration` | `registered`, `recovery_level`, `pcscf` |
| `ipsec` | `state` (`negotiating`, `established`, `rekeyed`, `failed`, `deleted`), `reason`, `n_sets`, `rekeys`, `cur_set` |
| `aka_v1_only` | `count`: challenges answered with AKAv1 because the network offered nothing better |
| `usim_state_io` | `count`: failed writes of the AKAv2 preference |

Keep the socket open in both directions: a client that closes its write side is
disconnected.

## Fields of `status`

A field is absent when it does not apply.

| Section | Fields |
|---|---|
| `modem` | `manufacturer`, `model`, `firmware`, `serial`, `imei` |
| `sim` | `ready`, `imsi`, `iccid`, `usim_state` |
| `radio` | `on` |
| `registration` | `state` (`not_searching`, `searching`, `registered`, `roaming`, `denied`), `mm_state`, `plmn`, `operator`, `guti`, `reject_cause` |
| `data` | `state` (`inactive`, `activating`, `active`, `deactivating`), `dnn`, `type` (`ipv4`, `ipv6`, `ipv4v6`), `ipv4`, `gateway`, `dns`, `ipv6`, `ipv6_prefix_len`, `gateway6`, `dns6`, `mtu`, `attempt`, `reject_cause`, `host_bound` |
| `ims` | `enabled`, `pdu_active`, `registered` |
| `voice` | `enabled`, `calls` (`id`, `state`, `direction`, `number`, `end_cause`, `end_reason`) |
| `sms` | `enabled`, `sca`, `used`, `capacity` |

The other sections show the state of the UE itself, for diagnosis:

| Section | Fields |
|---|---|
| `mm` | `registered`, `substate` and `update_status` (names of TS 24.501), `last_cause`, `gen`, `t3346_ms` |
| `link` | `radio_on`, `cell` (`idle`, `searching`, `connected`, `lost`), `available`, `sti_renewals` |
| `host` | `nas_session` (session active), `user_path` (data can flow), `desired` and `attach_wanted` (what the host asked for), `dereg_pending`, `session_gen`, `ip_gen`, `end_cause`, `own_backoff`, `transaction` |
| `ims_session` | `desired`, `session_gen`, `pcscf_gen`, `recovery_exhausted`, `network_backoff`, `retry_in_ms`, `rearm_in_ms`, `recovery_level`, `next_attempt_in_ms` |
| `backoff` | A list of `scope`, `origin` (`network` or `ue`), `cause`, `dnn`, `remaining_ms` or `forever` |

`stats` counts the wake-ups of the engine thread since the start, by cause:
`by_event`, `by_deadline` and `by_backstop`, with `loops` as their sum.

## Fields of `ims status` and `ims ipsec`

| Command | Fields |
|---|---|
| `ims status` | `enabled`, `pdu_active`, `registered`, `pcscf`, `impu`, `registration_expires_in_s`, `recovery_level`, `next_attempt_in_ms`, `aka` {`policy`, `algorithm`, counters}, `aka_learned`, `ipsec` {`mode`, `policy`, `state`, `reason`, `suite`, `n_sets`} |
| `ims ipsec status` | `mode`, `state`, `reason`, and `sets`: `id`, `role` (`cur`, `next`, `old`), `temporary`, `suite`, the four `spi_*` and `port_*`, `age_s`, `expires_in_s`, `lifetime_s`, `pending_txn` |
| `ims ipsec stats` | Counters, per set and in total |
| `ims ipsec export wireshark` | `format`, `sa_count`, `esp_sa` |

## Limits

| Limit | Value |
|---|---|
| Request line | 1024 bytes, or `too_long` |
| Clients | 16 |
| Pending requests | 8 per client, 64 in total, or `overloaded` |
| Unread output | 64 KiB, then the client is disconnected |
| SMS text | Basic Multilingual Plane only |
