# Upgrading

## From 0.3.1 to 0.3.2

**With the official UERANSIM gNB, first set the type of every DNN of the
subscribers to IPv4 in the core, `ims` included.** Version 0.3.2 can use IPv6, so it
requests IPv4 and IPv6 where 0.3.1 requested IPv4 only. A core that allows both
grants both, and this gNB then refuses the session: no data, no IMS.

In Open5GS, this is the *Type* of each session of the subscriber.

Then install the packages and restart the instances:

```sh
sudo apt install ./virtuallte_0.3.2_*.deb ./virtuallte-tools_0.3.2_all.deb
sudo systemctl restart 'virtuallte@*'
```

The configuration does not change. `[network] pdu_type`, if you have it, is ignored
with a warning: remove it.

From 0.3.0, follow the next section too, with the 0.3.2 packages.

## From 0.3.0 to 0.3.1

**After the upgrade, an instance does not register until its configuration is
completed and its USIM is set up.** Version 0.3.1 saves the sequence numbers of
each USIM ([usim.md](usim.md)), and only the core knows the current ones.

For each subscriber, choose one of these:

- **Renew it**: give it a new K and OPc, in the core and in the configuration.
  This is the simplest in a lab.
- **Migrate it**: import its sequence number from the core.

### Configuration changes

| Setting | Change |
|---|---|
| `[sim] mnc_length` | New and required: the number of MNC digits in the IMSI, 2 or 3 |
| `[sim] op` | Now an OP. If your file has an OPc there, rename the key to `opc` |
| `[sim] key`, `opc` | Must be exactly 32 hexadecimal digits |
| `[ims] aka_policy` | New. Set `lab-legacy` if your core sends plain `MD5` challenges |

### Procedure

1. Stop the instances and save the configuration:

   ```sh
   sudo systemctl stop 'virtuallte@*'
   sudo cp -a /etc/virtuallte /root/virtuallte-0.3.0
   ```

2. For the subscribers to migrate, [export the sequence
   numbers](#reading-the-sqn-from-open5gs) from the core.
3. Edit the configurations. Move the unused `*.conf` files out of
   `/etc/virtuallte`: the migration reads them all.
4. Install the packages:

   ```sh
   sudo apt install ./virtuallte_0.3.1_*.deb ./virtuallte-tools_0.3.1_all.deb
   ```

5. Declare the renewed subscribers, and only those:

   ```sh
   sudo vlte usim declare-new IMSI confirm
   ```

6. Start each instance once, then stop them all. This creates their state
   directories.

   ```sh
   sudo systemctl start virtuallte@ue1 virtuallte@ue2
   sudo systemctl stop 'virtuallte@*'
   ```

7. [Migrate](#migrating-the-usims) the other subscribers, if any.
8. Start the instances. `vlte -i ue1 status` must show `usim_state: ok`.

### Going back to 0.3.0

Stop the instances, install the 0.3.0 packages and restore the configuration.
Version 0.3.0 does not update the USIM state: when you return to 0.3.1, challenges
used in the meantime are no longer recognised.

## Migrating the USIMs

With every instance stopped:

```sh
sudo vlte usim migrate --sqn-file sqn.txt \
     --semantics-verified-by "J. Doe, Open5GS database" confirm
```

The file has one line per subscriber: `IMSI SQN last-used|next-to-use SOURCE`,
with the SQN in hexadecimal. The third word says whether it is the last number
used by the core, or the next one.

```
001010000000001 0000000004c1 next-to-use open5gs
```

- Every configured USIM must be in the file, or excluded with `--exclude IMSI`.
  An excluded USIM needs new secrets. Leave out those that are already set up.
- `--semantics-verified-by` records who checked the meaning of the numbers. It is
  required, because no core is on the verified list yet.
- Everything is checked before anything is written. If an error stops the
  migration half-way, fix it and run the command again with `--resume`.
- The migration is done once per host.

### Reading the SQN from Open5GS

With the instances stopped:

```sh
mongosh --quiet open5gs --eval '
  db.subscribers.find({}, {imsi: 1, "security.sqn": 1}).forEach(function (s) {
    var sqn = (s.security && s.security.sqn != null) ? BigInt(s.security.sqn.toString()) : 0n;
    print(s.imsi + " " + sqn.toString(16).padStart(12, "0") + " next-to-use open5gs");
  })' > sqn.txt
```

> **Note.** This command follows the source code of Open5GS 2.8.0 and has not been
> tried on a running core. Compare a few lines with the database before you use
> the file.

Renew, instead of migrating, a subscriber that was used with several cores or
whose database was restored: its number is not reliable.

The first authentication after the migration may trigger a resynchronisation.
This is normal.

## A host whose registry was lost

If `/var` was lost or emptied, the instances report `migration_pending` or
`registry`, and `setup-host` and `declare-new` are refused.

- **If some USIM states or entries are left**, [rebuild the
  registry](usim.md#rebuilding-a-registry).
- **If nothing is left**, set the host up again:

  ```sh
  sudo rm /etc/virtuallte/usim-host.witness
  sudo rm -f /etc/virtuallte/*.usim-new
  sudo vlte usim setup-host
  ```

  Then migrate the USIMs or give them new secrets. They are not new: do not
  declare them as such with their old secrets.
