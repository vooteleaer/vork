# ADR-0030: A device of my device is mine: one owner, one group

- **Status:** accepted (built 2026-11-19)
- **Date:** 2026-11-19
- **Irreversible:** no

## Context
ADR-0024 links two devices with both sides agreeing and left open whether linking is transitive. It wasn't: a laptop and a phone each linked to the home server didn't see each other until they were linked too, and every new device had to be linked with every other. In Tailscale, too, a device joins the owner's network once and sees all of it.

## Decision
1. **The owner's devices are one group.** Linking a device to any device of the group links it to all of them; unlinking it on any device unlinks it everywhere. The consent of ADR-0024 is still given once, between the new device and the one it's linked with.
2. **Each device keeps the group** (in `links.json`): for every device, when it was last linked and last unlinked (Unix seconds). The later of the two holds; a tie is unlinked. Linking or unlinking here sets "now", and always beats what's known, even if another device's clock ran ahead.
3. **Devices tell each other** (`/vork/devices`, in a session where the sender identified): the whole group, to each device until it has taken this revision, and again every 30 minutes. Only a node's own devices are heard; what they say about the receiver and the sender themselves is ignored, and times more than 5 minutes ahead of the receiver's clock are held back.
4. **Merging is per device, the later time wins**, so the group converges whatever order the messages come in, and a device that hadn't heard of an unlink can't bring the unlinked device back.
5. **An unlinked device leaves the whole group.** It's told (`remove`, ADR-0024) by the device it was unlinked on, and drops all of the owner's devices; the others drop it as they hear the group.
6. **`vork.toml` stays the list in force.** At start the group is made to agree with its `devices` (edited by hand, or a node from before groups: its devices count as linked long ago).

## Consequences
- Pairing a new device once is enough; the three devices of the example see each other within seconds of the second link.
- A device in the group can bring any node in: trusting a device now means trusting what it links. It already could reach the owner's services; now it can add to them too. Unlinking it anywhere undoes what it added only if those are unlinked too.
- Clock skew decides only races between a link and an unlink of the same device a few minutes apart.
- Unlink tombstones are kept; a group has at most a few hundred entries (512 taken from a message).
- Nodes from before this decision ignore `/vork/devices`; they are linked to the group's new devices only once they run a build that has it.

## Addendum: the map of the owner's network

The dashboard's map shows only the owner's devices and how they reach each other. Every 30 s a node asks each device, in a session where it identified, how that device reaches the others (`/vork/paths`): directly, or through which neighbor and in how many hops. A device answers only the owner's devices. The map draws a relay as a small grey point and, when a path has more hops than the relay, the nodes between that aren't known as one "?" point. When the first hop is another of the owner's devices that answers, the rest of the way is taken from its own answer, so a path through three or more of the owner's devices shows each of them; the "?" stands only for nodes the map can't name (which may include the owner's devices behind a stranger's relay). A device that doesn't answer yet (an older build) is drawn as this node sees it.

The map keeps its points between refreshes and moves them with a small force simulation (linked points pull together, all push apart, a point lying on a link it isn't part of moves off), so a change glides into place instead of redrawing the map. The first layout is worked out at once, from a few starts, taking the one with the fewest crossing links. A relay or `?` no longer told about fades and stays 30 s before it goes, so a path that flickers between relays doesn't make the map jump. Points can be dragged; with reduced motion asked for, the map moves straight to its new layout.

## Addendum (2026-11-28): names in the group

A device's name and `.vork` label came from its announce, worked out anew on each node from the devices heard at that moment. A device that went offline lost its name (the dashboard showed its address) and its label, and another device sharing its name could take that label (`kodu-2` became `kodu`) until it came back.

Names are now part of the group. Each entry has the device's `name`, its `label` and when it gave them (`named`, Unix seconds), next to `added` and `removed`. A device speaks for itself: its group message carries its own name and label (`me`), which the others put in their entry for it; entries for other devices pass on as before, the later `named` winning. So every device knows every device's name and label whether it's heard or not, and keeps them in `links.json`.

A device chooses its label when it first has a name, or is renamed: its name as a DNS label (ADR-0025), or with `-2`, `-3`… the first that no other device in the group holds. It keeps it after that, whatever other devices do; linking another device, or a device going offline, never changes a label. Two devices that chose the same one at once (neither had heard of the other's) are put right: the one that chose first holds it, and the other, when it hears of that, chooses again and tells the group. A device that hasn't given a label (a node from before this) gets its announced name's, made free of the labels held, so it never takes one.

The `.vork` resolver, the dashboard (`device_names` in the status) and the names applications are told for the owner's devices (storage's) all read the group. Nodes from before ignore the new fields and `me`.

IPv4 addresses are in the group too (`ipv4`, with when it was chosen, `v4_at`, kept apart from the label's time so a new address never costs a device its label). A device's address is its derived one (ADR-0021) unless another device holds that first, or a device that tells no address (a node from before) derives it; then the next free one up in `198.18.1.0`–`198.18.255.255`. Two that chose the same at once are put right as labels are. Every device's alias table takes the group's addresses for the owner's devices, so a device has the same IPv4 address everywhere whether it's online or not, where before the second of two devices deriving one address got a different local alias on each machine. A node whose own address has to move restarts, so its interface takes the new one.

A Lite device (ADR-0010) keeps no group and can't give its own name, so a full node that hears it puts its announced name, a label and an address in its entry for it, chosen as a device chooses its own, and the group passes them on: a Lite device keeps its name and address while it's offline too.
