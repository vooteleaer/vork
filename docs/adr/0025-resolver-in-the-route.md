# ADR-0025: The resolver at fd00::53; device names

- **Status:** accepted
- **Date:** 2026-11-19
- **Irreversible:** no (the resolver address is in every client's DNS settings once used)

## Context
ADR-0018 gave the `.vork` domain. Two things were left: where the resolver listens, and which names it may answer. Binding port 53 on the node's address needs a privilege the service doesn't otherwise have, and on Android the VPN can't send only one domain to a server: whatever it names becomes the phone's DNS server for everything. Names are announced by the nodes themselves, so any node can claim any name.

## Decision
- **The resolver is `fd00::53`**, inside the `fd00::/8` route: queries reach the node through the interface like any packet, and it writes the answers back into it. No port is bound and no privilege needed, on every platform alike. (An identity whose address starts with fifteen bytes `00…0053` would collide; not a real risk.)
- **What it answers:** `<name>.vork` for **this node and the owner's devices** (those linked, ADR-0024) by their announced name made a DNS label (lower case, other characters turned into `-`, at most 40, as the apps show it); `<address>.vork` for **any node**, in full; by 8 or more leading digits only for this node and the owner's devices (a stranger's prefix could be ground). Other names under `.vork` are NXDOMAIN; AAAA only (A is answered with no records).
- **Wired into the OS for `.vork` only** where it can be: Linux through systemd-resolved (`resolvectl dns <if> fd00::53`, `domain <if> ~vork`), Windows through an NRPT rule.
- **Android:** the VPN makes `fd00::53` the phone's DNS server and the node **forwards everything else** to the network's own servers, which the app tells it (`dns_upstream`, again on every change of network; public resolvers only when the network names none). The app is excluded from its own VPN, so the node's traffic, these questions included, never loops back into it.

## Consequences
- `ssh home-server.vork` works from the owner's own devices; a stranger announcing the same name gets nothing.
- On Android, DNS for the whole phone goes through the node while the VPN is on: a node that stops answers nothing, so the VPN must come down with it. Large answers that need TCP aren't forwarded yet (clients use EDNS over UDP).
- Petnames from a file, PTR, and IPv4 aliases (ADR-0021) are still to come.

## Addendum: IPv4 aliases now (ADR-0021)
On the first phone test the browser asked only for `A` (and `HTTPS`), never `AAAA`: Android and Chrome don't ask for IPv6 addresses on a network whose only IPv6 route is `fd00::/8`. So `A` queries are answered now with ADR-0021's local aliases from `198.18.0.0/15` (this node is `198.18.0.1`; the table in `<state>/aliases.json`), the range is on the interface (the Android VPN; on Linux unless a route already covers it), and the node translates: IPv4 from a program here to an alias becomes IPv6 to that node (TCP's MSS lowered by 20 so the result fits the MTU; ICMP echo as ICMPv6 echo; fragments and other protocols dropped), and answers in those conversations come back as IPv4. Conversations begun by the far end stay IPv6. Choosing among candidate ranges and translating ICMP errors are still to come.

## Addendum (2026-11-20): devices sharing a name
Two devices with the same name (two Home Assistants) both answered to it, and which one a name led to changed as devices were linked. Now the device linked first keeps the name and the others get `-2`, `-3`… in the order they were linked (the group's times, ADR-0030, the same on every device), skipping numbers another device's own name has; linking another device never takes a name away. A node answers to its own name itself, so a device named like it gets a number there. The dashboard shows each device's name as it resolves.

## Addendum (2026-11-28): labels kept in the owner's group
The numbering above was worked out on each node from the devices heard at the moment, so a device offline lost its label and another of the same name could take it. Labels are now chosen once by each device and kept in the owner's group (ADR-0030, its addendum of this date): a device's `.vork` name stays the same whether it's online or not, and changes only when it's renamed. A node answers to its own label (which may have a number now, when another device held its name first).

## Addendum (2026-12-01): Linux without systemd-resolved
Many Linux machines have no systemd-resolved (Debian servers with ifupdown and dhclient, Alpine, containers), and there `.vork` names didn't work at all: the node only logged "point .vork at fd00::53 yourself". `/etc/resolv.conf` can't send one domain to one server (glibc asks its servers in turn, and an NXDOMAIN from the first ends it; musl asks them all and takes the first answer), so the node now **goes first in it** and passes other names on, as on Android:
- **Where systemd-resolved doesn't take `.vork`**, the node writes `/etc/resolv.conf` with `nameserver fd00::53` first, two of the machine's servers after it, `options timeout:1` (and without `rotate`), and the rest of the file as it was. It answers `.vork` itself and passes other names on to the machine's servers (through the exit while one is used, so a Linux device's names go through its exit without systemd-resolved too).
- **Names never depend on the node:** when it isn't running, `fd00::53` has no route, the system's resolver gets an error at once and asks the next server. The machine's servers stay in the file for that.
- **The machine's file is kept** in the state directory and put back when the node stops; the Linux service's stop step (`vork dns-restore`) does it after a node that didn't stop cleanly, and a node starting again over its own file takes the kept one.
- **A DHCP client writing the file again** (every lease renewal) is followed: every 5 s the node looks, takes the new servers as the ones it passes names on to, and goes first again. The file is written in place, as dhclient does, so a symlink stays and the service needs only `ReadWritePaths=-/etc/resolv.conf`.
- **Left alone:** a file that points at systemd-resolved's stub (127.0.0.53), Tailscale's (it keeps the file itself; the two would take turns), and any machine with `dns = "off"` in `vork.toml`.
- A local forwarder that itself reads `/etc/resolv.conf` for its servers (dnsmasq with its defaults, named in the file as 127.0.0.1) would pass names back to the node in a loop until they time out: such a machine wants systemd-resolved, or `dns = "off"`.

## Addendum (2026-12-02): Haiku, over IPv4
Haiku's interface is IPv4 only (ADR-0021), so it can't ask `fd00::53`. The resolver also answers UDP to **`198.18.0.53`**: in the devices' range, so it's routed to the interface everywhere, and in `198.18.0.x`, which no device is given. It answers over the IP version it was asked over, and on an interface without IPv6 an `AAAA` question gets the name with no records (the device's address comes from `A`). Haiku's resolver asks every name of the same servers, so on Haiku the node always goes first in `/boot/system/settings/network/resolv.conf`, as above for Linux. Haiku's DHCP rewrites only its own block in that file; the node takes the file again whenever it isn't exactly as the node wrote it, a changed server included.
