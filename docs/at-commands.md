# AT commands

The AT port follows TS 27.007 and TS 27.005. The supported commands are listed in
[usb.md](usb.md#at-port); others answer `ERROR`. This page describes how attach,
data and registration commands behave. AT, MBIM and `vlte` control the same modem.

## `+CFUN`

`AT+CFUN=1` switches the radio on, `AT+CFUN=4` or `0` switches it off.
Switching it off de-registers and ends all sessions. A data session opened with
AT comes back when the radio is on again.

## `+CGATT`

| Command | Effect |
|---|---|
| `AT+CGATT?` | `1` when registered, else `0` |
| `AT+CGATT=0` | De-registers and ends all sessions, IMS included. The modem stays detached, even after a radio cycle |
| `AT+CGATT=1` | Registers. `+CME ERROR: 30` if the radio is off |

- The answer comes when the operation is finished, or `+CME ERROR: 31` after 60 s.
  The operation then continues in the background.
- If the network refuses the registration, the error gives its cause.
- `+CME ERROR: 148` means that another interface changed the state meanwhile.
- After `AT+CGATT=0` then `1`, a data session opened with AT comes back by itself.
  After an MBIM detach, the host must open it again.

## `+CGDCONT`

`AT+CGDCONT=1,"IPV4V6","internet"` sets the type (`IP`, `IPV6` or `IPV4V6`) and the
DNN of the session that `+CGACT` opens. `AT+CGPADDR=1` then shows its address, or
both.

## `+CGACT`

`AT+CGACT=1[,<cid>]` opens the data session, attaching first if needed.
`AT+CGACT=0` closes it. With the radio off, `AT+CGACT=1` answers
`+CME ERROR: 30`.

If the network releases the session, the modem opens it again unless
`[data] auto_reconnect` is `false`.

When the network refuses the session, or a back-off timer is running, the error
follows the 5GSM cause:

| 5GSM cause | `+CME ERROR` |
|---|---|
| #26 insufficient resources | 126 |
| #27 missing or unknown DNN | 127 |
| #28 unknown PDU session type | 128 |
| #29 authentication failed | 129 |
| #50, #51, #57, #58, #61 session type not allowed | 192, 193, 196, 197, 230 |
| #67 insufficient resources for slice and DNN | 205 |
| #68 unsupported SSC mode | 206 |
| #69 insufficient resources for slice | 207 |
| others | see TS 27.007 table 9.2.2.2.3, else 100 |

After a back-off, the session opens by itself when the timer ends.

## `+CGEREP` and `+CGEV`

With `AT+CGEREP=1`, the modem reports the sessions:

| Report | Meaning |
|---|---|
| `+CGEV: ME PDN ACT <cid>` | The session is up |
| `+CGEV: NW PDN DEACT <cid>` | Ended by the network |
| `+CGEV: ME PDN DEACT <cid>` | Ended by the modem or the host |

A detach is reported as the end of each session, not with a `DETACH` code. A
modification by the network, such as new QoS or DNS, is not reported.

## `+CIREG`

Shows the IMS registration.

| Command | Answer |
|---|---|
| `AT+CIREG?` | `+CIREG: <n>,<registered>[,<services>]` |
| `AT+CIREG=1` | Reports changes as `+CIREGU: <registered>` |
| `AT+CIREG=2` | Reports changes as `+CIREGU: <registered>[,<services>]` |
| `AT+CIREG=0` | No reports (default) |

`<services>` is the sum of 1 for voice and 4 for SMS.
