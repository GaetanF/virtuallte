# The `vlte` command

`vlte` controls the instances of a host: status, radio, data, calls, SMS, events
and USIM. It is in the `virtuallte-tools` package. From the source tree, run
`tools/vlte`.

```sh
vlte list                          # instances of this host
vlte -i ue1 status
vlte -i ue1 data connect internet
vlte -i ue1 voice dial +12025550101 --wait
vlte -i ue1 sms send +12025550101 hello
vlte -i ue1 monitor                # events, until Ctrl-C
```

Members of the `virtuallte` group can use it without root:

```sh
sudo usermod -aG virtuallte "$USER"     # then log in again
```

## Instances and selection

An instance is named after its configuration file: `/etc/virtuallte/ue1.conf` is
`ue1`, started as `virtuallte@ue1`. Names are lower case
(`[a-z0-9][a-z0-9_-]{0,31}`).

`vlte` uses the instance given by `-i NAME`, else by `$VLTE_INSTANCE`, else the
only one running. With several running, it asks for a name.

| State in `vlte list` | Meaning |
|---|---|
| `running` | The instance answers |
| `stopped` | Configured, not running |
| `stale` | The daemon died and left its socket |
| `denied` | You are not in the `virtuallte` group |

Sockets are looked up in `/run/virtuallte` and, for a daemon run by a normal user,
in `$XDG_RUNTIME_DIR/virtuallte`. `$VLTE_RUNTIME_DIR` replaces both.

## Commands

| Command | Effect |
|---|---|
| `list` | List the instances |
| `status` | Show the modem, SIM, registration, data, IMS, calls, SMS |
| `stats` | Show wake-up counters |
| `radio on\|off` | Switch the radio |
| `attach on\|off` | Register, or de-register and end all sessions |
| `data connect [APN]` | Open the data session, switching the radio on if needed |
| `data disconnect [--force]` | Close it; `--force` if the MBIM host opened it |
| `data on\|off` | Block or allow data, keeping the registration and IMS |
| `voice list` | List the calls |
| `voice dial NUMBER [--wait]` | Call; `--wait` follows the call to its end |
| `voice answer [ID]`, `voice hangup [ID]` | Answer, hang up |
| `voice dtmf ID DIGITS [--ms N]` | Send tones |
| `voice mute on\|off` | Mute the microphone side |
| `voice monitor [--auto-answer]` | Follow the calls |
| `sms list` | List the messages, without their text |
| `sms read INDEX`, `sms delete INDEX` | Read (and mark as read), delete |
| `sms send NUMBER TEXT…` | Send, and wait for the network's answer |
| `ims status` | Show the IMS registration |
| `ims ipsec status\|stats` | Show the security associations, the counters |
| `ims ipsec export --wireshark FILE` | [Export the ESP keys](#ims-ipsec-export) |
| `diag crypto on\|off\|status` | [Log the keys](#diag-crypto) |
| `usim …` | [Manage the USIM](#usim) |
| `monitor` | Show the events |
| `shell [--auto-answer]` | Read commands from the terminal or a script |
| `audio [options]` | Play or record the audio of calls, as [`vlte-audio`](ims-voice.md#tools) |

Options: `-i NAME`, `--json`, `--timeout SECONDS` (10 by default).

Notes:

- Only one data session and one call exist at a time, whoever opened them (`vlte`,
  AT or MBIM). A second request answers `busy`.
- `data connect` returns once the request is accepted. Follow the result with
  `status` or `monitor`.
- If `sms send` ends with `timeout`, the message may still be delivered.

### Scripts

`--json` prints the answer of the daemon on one line. The fields are in
[control-protocol.md](control-protocol.md).

```sh
vlte -i ue1 status --json | jq -r .registration.state
vlte -i ue1 monitor --json | jq -c 'select(.event=="sms")'
```

`shell` runs several commands in one session, and adds `wait STATE [ID] [SECONDS]`
and `sleep SECONDS`. In a script, the first error stops it.

```sh
vlte -i ue1 shell <<'END'
radio on
sleep 5
dial +12025550101
wait active
sleep 20
hangup
END
```

### `ims`

```console
$ vlte -i ue1 ims status
enabled: yes
pdu_active: yes
registered: yes
pcscf: 10.45.0.1
impu: sip:001010000000001@ims.mnc001.mcc001.3gppnetwork.org
registration_expires_in_s: 3599
recovery_level: none
aka: policy=standard algorithm=AKAv1-MD5 v1_answers=1 learn_failures=0 learn_io_failures=0 challenge_retransmits=0
aka_learned: none
ipsec: mode=required policy=standard state=established reason=none suite=alg=null;ealg=aes-gcm-us n_sets=1
```

`recovery_level` is explained in
[ims-protocol.md](ims-protocol.md#recovery-levels). When IPsec fails, `reason`
says why:

| Reason | Meaning |
|---|---|
| `no-server`, `bad-server` | The P-CSCF sent no `Security-Server`, or an invalid one |
| `no-common` | No algorithm in common: see `ipsec_policy` |
| `rejected-494`, `rejected-421` | The P-CSCF refused the agreement |
| `unprotected-ok` | The P-CSCF accepted the registration without IPsec |
| `icv-on-register` | A protected answer failed its integrity check |
| `temp-expired` | The registration was not completed in time |
| `no-port` | No free port in `ipsec_port_range` |
| `rand-reused` | The network repeated an old challenge |
| `retransmit` | The network repeated its last answer |
| `spi-clash`, `no-room` | Conflict with the associations in use |
| `state-io` | The USIM state could not be written |
| `crypto` | The keys could not be computed |

### `ims ipsec export`

Writes the ESP keys in use to a file for Wireshark, to decrypt a capture
(`[pcap] path`). The [crypto diagnostic](#diag-crypto) must be on.

```sh
vlte -i ue1 diag crypto on
vlte -i ue1 ims ipsec export --wireshark ~/ims-sa.uat
vlte -i ue1 diag crypto off
mkdir -p /tmp/ws-ims && cp ~/ims-sa.uat /tmp/ws-ims/esp_sa
WIRESHARK_CONFIG_DIR=/tmp/ws-ims tshark -r ims.pcap \
    -o esp.enable_encryption_decode:TRUE -o esp.enable_authentication_check:TRUE \
    -d udp.port==6101,sip
```

Replace 6101 with the protected port shown by `vlte ims ipsec status`. The format
is that of Wireshark 4.6; other versions may differ.

**The file lets anyone decrypt the captured traffic.** It is created with mode
`0600`, and an existing file is never overwritten. Delete it after use.

### `diag crypto`

Writes the keys and authentication values of the instance to its log, tagged
`[crypto]`. Use it for diagnosis only. It is off again after a restart, unless
`[diag] crypto` is set.

### `usim`

The commands that manage the [USIM state](usim.md). Those that change something
end with `confirm`.

| Command | Purpose |
|---|---|
| `usim status` | Show the state |
| `usim declare-new IMSI confirm` | Declare a new subscriber, before the first start |
| `usim provision --new-usim IMSI confirm` | The same, for an instance that has already started |
| `usim provision --lab-zero-sqn IMSI confirm` | Start a used subscriber from zero, on a test network |
| `usim migrate --sqn-file FILE [options] confirm` | Import the sequence numbers of used subscribers ([upgrade.md](upgrade.md#migrating-the-usims)) |
| `usim reprovision --new-secrets confirm` | Take the new K and OPc of the configuration |
| `usim recover confirm` | Restore a lost or damaged state |
| `usim recover --rebuild-registry confirm` | [Rebuild the registry](usim.md#rebuilding-a-registry) |
| `usim transfer INSTANCE confirm` | Follow an instance that changed account or directory |
| `usim evict IMSI confirm` | Remove the registry entry of a subscriber |
| `usim aka-reset [REALM]` | Forget that a network uses AKAv2 |
| `usim setup-host` | Prepare a host without systemd |

All need root, except `status` (the `virtuallte` group) and `recover` and
`aka-reset` on a running instance (its own account). `--config FILE` and
`--state-dir DIR` point to files that are not in the default places.

### `--device`

`vlte --device /dev/cdc-wdmN voice …` sends the voice commands over MBIM instead
of the control socket, from the machine the modem is attached to. Stop
ModemManager first.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Done |
| 1 | Refused by the instance |
| 2 | Usage error |
| 3 | Instance not running, or not chosen |
| 4 | No answer, or connection lost |
| 5 | Permission denied |
| 130 | Interrupted |
