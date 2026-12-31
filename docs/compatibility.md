# Compatibility and known limitations

## What works

Tested end to end on a lab network (UERANSIM simulates the radio), with two
Android virtual devices (Cuttlefish) connected over USB/IP:

| Component | Version |
|---|---|
| gNB | UERANSIM 3.4.0, official release |
| 5G core | Open5GS 2.8.0 |
| IMS core | Kamailio; [a fix is needed for IPsec](#ims-core) |
| Host | Debian 12, amd64 |

| Function | Notes |
|---|---|
| 5G registration and data | IPv4 |
| IMS registration | with or without IPsec |
| Voice calls | incoming and outgoing, short calls only |
| SMS over IMS | sent and received |

Short audio gaps (100 to 300 ms) were heard when the virtual machine running
the Android devices stalled. The cause is not established.

## Not yet tested end to end

These functions are implemented, but in this version they were only tested
against the project's simulated network, or not at all:

- **Long runs**: calls of 10 minutes or more, 24 hours of operation, renewal
  of the IMS registration.
- **Failures**: recovery after a radio, gNB, core or IMS outage.
- **Idle mode**: a call or SMS that arrives while the UE is idle.
- **IMS options**: AES-GCM for IPsec (`ipsec_policy = standard`),
  AKAv2-SHA-256, several P-CSCFs.
- **IPv6**: data, SMS, calls and IPsec over IPv6 or IPv4v6.
- **USIM migration** with the sequence number read from a live core
  ([upgrade.md](upgrade.md)).
- **USB**: the Raw Gadget backend and the USB audio profile.

## UERANSIM

VirtualLTE needs no modified gNB: the reference is the **official UERANSIM
v3.4.0** (`github.com/aligungr/UERANSIM`), unpatched.

- `[ran] rls_version` must equal the version of the gNB, which silently drops
  the datagrams of any other one. The default is `3.4.0`; another release
  needs this key ([configuration.md](configuration.md#ran)) and was not tried.
- **After a restart of the AMF, the official gNB does not set its NG
  connection up again.** The UE still sees the cell, but its registrations
  get no answer (T3510 expires). Restart the gNB; the UE then registers.
- **It refuses any PDU session that is not IPv4.** Set the DNNs to IPv4 in the
  core, or use a gNB that accepts IPv6
  ([IPv4 and IPv6](integration.md#ipv4-and-ipv6)).
- It does not carry out the modification of a PDU session's radio resources:
  a dedicated QoS flow for voice (5QI 1) is not available through it. Calls
  use the default flow of the IMS session.
- There is no radio: coverage, signal levels and handovers are not those of
  a real cell. Only 5G (NR) is implemented: there is no LTE or EPC mode,
  although some hosts display "LTE" for the modem.

## IMS core

- **Kamailio P-CSCF with IPsec.** The `ims_ipsec_pcscf` module of Kamailio
  6.1.6 keeps the UE's protected ports only when the Via of the first
  REGISTER carries port 5060. VirtualLTE sends from port 5062, so requests to
  the UE left the P-CSCF unprotected. The development branch of Kamailio has
  the fix, and is the version tested.
- Kamailio offers `hmac-sha-1-96` with `aes-cbc`, not `aes-gcm-us`: it needs
  `ipsec_policy = lab-compat`. An offer without encryption (`ealg=null`) is
  refused by design.
- The P-CSCF must stay on **UDP**: turn off its switch to TCP for large
  messages (`udp_mtu`, `udp_mtu_try_proto`).
- The firewall between the UE's IMS addresses and the P-CSCF must accept ESP
  and the protected UDP ports of both sides.
- A core that challenges with plain Digest MD5 needs `[ims] aka_policy =
  lab-legacy` (without IPsec).

## Known limitations

- One SIP message is at most 4096 bytes, over UDP: no SIP over TCP
  ([ims.md](ims.md#known-limits)).
- The MTU is 1500. Only a smaller one announced by the IPv6 router is taken
  into account, and there is no path MTU discovery.
- The link to the gNB is IPv4.
- G.711 is the only voice codec; no SRTP, no dedicated voice flow
  ([ims-voice.md](ims-voice.md#known-limits)).
- SMS over IMS only, never over NAS.
- The USB audio profile needs the USB/IP backend. USB/IP has no
  authentication or encryption.
- A systemd drop-in that sets `User=` on `virtuallte@.service` does not
  work: `/run/virtuallte` belongs to root.
- The macOS build is for development: USB/IP backend only, no package.
