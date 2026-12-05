# MBIM data session and SMS configuration

How VirtualLTE answers the MBIM host for the data PDU session (`CONNECT`) and
the SMS service-centre address (`SMS_CONFIGURATION`). Code:
`src/mbim_frontend/mbim_connect.{h,c}`, `src/core.c` (deferred answer),
`src/ue_engine/ue_engine.c` (`data_wanted`).

## Sessions

- One data PDU session (5GS PSI 1, `[network] dnn` by default). The internal
  IMS PDU session (`ims` DNN, PSI 2) is never visible to the host: a `CONNECT`
  with AccessString `ims` is refused with `INVALID_ACCESS_STRING` when IMS is
  enabled, and nothing the host does on `CONNECT` releases it.
- The data session comes up on its own after registration (autonomous mode,
  unchanged). The host's `CONNECT` binds its **MBIM SessionId** to that session;
  the SessionId is echoed in every answer and in `IP_CONFIGURATION`, and is
  never the 5GS PSI.

## CONNECT set

| Situation | Answer |
|---|---|
| Activate, session already ACTIVE on the requested DNN (or AccessString empty) | immediate `ACTIVATED` (the common case, e.g. RouterOS) |
| Activate, session inactive/establishing/releasing | request sent, `COMMAND_DONE` **deferred** until ACTIVE, rejected (status `FAILURE`, `NwError` = 5GSM cause) or 55 s |
| Activate another DNN or another SessionId while a session exists | `MAX_ACTIVATED_CONTEXTS` |
| Activate while a previous CONNECT is still pending | `BUSY` |
| Deactivate the host's session (or the unbound auto session) | release requested, answer deferred until INACTIVE (immediate if already inactive) |
| Deactivate a SessionId the host does not own | immediate `DEACTIVATED` |
| Malformed request (short IB, command > 1, bad AccessString) | `INVALID_PARAMETERS` / `INVALID_ACCESS_STRING` |

`CONNECT` query reports the real state (`ACTIVATING`, `ACTIVATED`,
`DEACTIVATING`, `DEACTIVATED`) for the queried SessionId. A deferred answer is
dropped (not sent) when the host session dies (MBIM OPEN/CLOSE, USB reset or
disconnect); the PDU intent stays. When the deadline passes on an activation,
the intent is withdrawn so the session does not appear after a failure.

The spontaneous `CONNECT` indication stays disabled (RouterOS compatibility).

## DISCONNECT is data only

Deactivation releases the data PDU session and nothing else: the radio stays
on, the 5GMM registration stays, the IMS PDU session and the IMS registration
stay (SMS keeps working). The engine keeps a durable `data_wanted` intent so
the autonomous re-connect does not undo a host deactivation, and a `CONNECT`
issued before registration is honoured once registered. Radio off is only
`RADIO_STATE` set off.

## SMS service-centre address

- Initial value: `[sms] sca` (`+digits`), empty by default.
- `SMS_CONFIGURATION` set with a non-empty ScAddress replaces it (validated as
  `+digits`/`digits`, at most 20 digits, else `INVALID_PARAMETERS`); an empty
  ScAddress keeps the current one. The query reports it.
- `SMS_SEND` with a PDU that carries no SCA (first octet `00`) gets the SCA
  inserted. Consequence over IMS: RP-DA carries the SCA and, without
  `[sms] smsc_psi`, the MO Request-URI becomes `tel:<SCA>` instead of
  `sip:<recipient>@<realm>;user=phone` (TS 24.341 §5.3.1.2). A PDU with its own
  SCA, or any PDU when no SCA is known, is forwarded unchanged.

## Tests

- `tests/mbim_connect_test.c`: parsing, decision table, query, deferred
  completion rules, handler wiring.
- `tests/mbim_core_queues_test.c` (Linux): deferred `CONNECT` completion and
  abandonment through `core.c`.
- `tests/ue_autonomous_integration_test.c`: against a scripted gNB/core,
  DISCONNECT releases only PSI 1 (radio, registration and IMS PDU stay, no
  re-establishment), then CONNECT brings it back.
- `tests/mbim_sms_store_test.c`: SCA set/query, insertion, untouched PDUs.
