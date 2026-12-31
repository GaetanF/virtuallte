# The virtual USIM

Like a real USIM, the virtual one remembers the sequence numbers (SQN) of the
authentication challenges it has accepted, and refuses to answer the same one
twice. It saves them on disk, for 5G and IMS together.

**An instance whose USIM state is not ready does not register.** This page
explains how to set it up and repair it. To upgrade from 0.3.0, follow
[upgrade.md](upgrade.md). The commands are listed in [cli.md](cli.md#usim).

## Setting up a USIM

| The subscriber | What to do |
|---|---|
| Is new: its K and OPc were never used | `sudo vlte usim declare-new IMSI confirm`, then start the instance |
| Was used before, by any UE | Give it new secrets in the core and declare it new, or [import its SQN](upgrade.md#migrating-the-usims) |

The declaration is used once, at the next start of the instance. It is void if
the IMSI, K or OPc changes in the meantime. It is stored in
`/etc/virtuallte/NAME.usim-new`: do not put this file in an image or a backup.

Nothing else is needed afterwards. The state survives restarts and package
upgrades, and reinstalling the virtual machine or the Android device that uses
the modem does not affect it. Keep `/var/lib/virtuallte/NAME`, and do not run
`systemctl clean` on the instance.

### Without systemd

1. Prepare the host once: `sudo vlte usim setup-host`.
2. Add the account that runs the daemon to the `virtuallte-usim` group, unless it
   is root.
3. Start the instance once, to create its state directory.
4. Declare the USIM:

   ```sh
   sudo vlte usim -i NAME --config FILE provision --new-usim IMSI confirm
   ```

   Add `--state-dir DIR` if the directory is not `/var/lib/virtuallte/NAME`.

### On a test network

`sudo vlte usim provision --lab-zero-sqn IMSI confirm` starts a used subscriber
from zero, without importing its SQN. Old challenges can then be replayed: do
this on a test network only.

## When the state is refused

The daemon keeps running but does not register. `vlte status` shows the reason in
`usim_state`, and the log gives the cause with the command to run. No restart is
needed after the repair: switch the radio on again.

| `usim_state` | Cause | What to do (as root) |
|---|---|---|
| `ok` | | |
| `never_provisioned` | The USIM was not set up | [Set it up](#setting-up-a-usim) |
| `migration_pending` | The host was not set up | `setup-host`, then set the USIM up. If the registry was lost, see [upgrade.md](upgrade.md#a-host-whose-registry-was-lost) |
| `lost`, `corrupt` | State file missing or damaged | `recover confirm` |
| `registry` | Registry missing or damaged | `recover --rebuild-registry confirm`. If only this USIM is concerned: new secrets |
| `moved` | The state directory changed | `recover confirm` |
| `foreign_owner` | The instance runs under another account | `transfer INSTANCE confirm` |
| `identity` | K or OPc changed | `reprovision --new-secrets confirm` |
| `blocked` | Excluded from the migration | New secrets |
| `exhausted` | No sequence number left | New secrets, after `evict IMSI confirm`. After 16 sets of secrets: a new IMSI |
| `no_sim` | `sim_present=false` | |
| other | | See the log |

**New secrets** means a K drawn at random and never used anywhere. Set it in the
core and in the configuration, then run
`vlte usim -i NAME reprovision --new-secrets confirm`.

After a repair, the first authentication may trigger a resynchronisation with the
core. This is normal.

### AKAv2 preferences

The state also remembers which IMS networks use AKAv2, to refuse a downgrade to
AKAv1 ([ims.md](ims.md#aka-algorithms)). After some repairs this is no longer
known, and AKAv1 is refused everywhere until `vlte usim aka-reset`.

## What is stored

| File | Content |
|---|---|
| `/var/lib/virtuallte/NAME/usim-*.state` | Accepted sequence numbers, the last 64 challenges, AKAv2 preferences |
| `/var/lib/virtuallte-usim-registry/` | The USIMs of the host, and an upper bound of their sequence numbers, used by `recover` |
| `/etc/virtuallte/usim-host.witness` | A mark that the host has been set up |
| `/etc/virtuallte/NAME.usim-new` | A declaration not used yet |

K and OPc are never stored there, but the IMSI is. The registry is shared by all
the instances of a host, so two of them cannot use the same USIM. On macOS, it is
in `/Library/Application Support/VirtualLTE/`.

### The first start

Before the daemon, the systemd unit runs `virtuallte-usim prestart` as root. It
sets the host up if it has never been, and provisions the USIM if you declared it
new. It never repairs or replaces anything.

## Rebuilding a registry

`sudo vlte usim recover --rebuild-registry confirm` creates the registry again
from the configurations, entries and states that are left. A USIM whose entry was
lost needs new secrets.

- If a state directory is not in the default place, add
  `-i NAME --state-dir DIR`.
- If an entry cannot be read, remove it first with `vlte usim evict IMSI confirm`.

## Changing secrets

The registry remembers the sets of K and OPc used with each IMSI, 16 at most, as
digests. Going back to an earlier set is accepted when its last sequence number
is known, and refused otherwise.

To erase this history, for example to recycle a test host, first retire all the K
and OPc it used. Then:

1. Stop every instance.
2. Remove `registry.meta` and the `entry-*` files of the registry,
   `/etc/virtuallte/usim-host.witness`, `/etc/virtuallte/*.usim-new`, and the
   `usim-*.state` files of the instances.
3. Run `vlte usim setup-host`, then set each USIM up again.

## Security

The USIM protects against challenges replayed by the network, not against the
administrators of the host.

- Members of the `virtuallte-usim` group can block each other's USIMs, but not
  change them.
- Root is trusted when it declares a USIM new.
- An old challenge may be accepted again if you restore the state from a backup
  or a snapshot, use one USIM on two hosts, or declare a used USIM new.
