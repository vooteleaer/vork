//! Linking devices into one owner's private network, with both sides
//! agreeing (ADR-0024). One node asks (`link`), the other's owner allows or
//! dismisses it in their app (or `vork allow` on a server); only then are
//! they each other's devices. Either may unlink, and the other learns it.
//!
//! The messages are requests to the built-in path `/vork/link` in a session
//! where the sender has identified, so the receiver knows who asks. What
//! hasn't been answered yet waits in an outbox and is sent again until it is.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use crate::identity::Hash;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Request {
    /// Who asks: a node address, hex.
    pub address: String,
    /// The name it gave.
    #[serde(default)]
    pub name: String,
    /// Unix seconds.
    pub since: u64,
    /// It came with a link this node handed out (one that still asks the owner).
    #[serde(default)]
    pub with_link: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Outgoing {
    pub address: String,
    /// "request", "accept", "dismiss" or "remove".
    pub op: String,
}

#[derive(Serialize, Deserialize, Default, Debug)]
pub struct Links {
    /// Nodes this one asked, not answered yet.
    #[serde(default)]
    pub pending: Vec<String>,
    /// Nodes asking this one, waiting for the owner.
    #[serde(default)]
    pub requests: Vec<Request>,
    /// Messages to deliver.
    #[serde(default)]
    pub outbox: Vec<Outgoing>,
    /// The owner's devices as this node knows them, with when each was
    /// linked or unlinked (ADR-0030): shared with the other devices, so a
    /// device linked to one is linked to all, and one unlinked anywhere is
    /// unlinked everywhere.
    #[serde(default)]
    pub group: BTreeMap<String, Member>,
    /// Counts changes to `group`: a device that has heard this one needn't hear it again.
    #[serde(default)]
    pub group_rev: u64,
    /// This node's own name and `.vork` label in the group, as it told the
    /// other devices (they keep it in their entry for it).
    #[serde(default)]
    pub me: Named,
    #[serde(skip)]
    file: Option<PathBuf>,
}

/// One of the owner's devices: when it was last linked and unlinked (Unix
/// seconds, 0: never; the later one holds, a tie is unlinked), and its name
/// and `.vork` label as the device itself last gave them. Kept while it's
/// offline, so its name never depends on whether it's heard now.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Member {
    #[serde(default)]
    pub added: u64,
    #[serde(default)]
    pub removed: u64,
    #[serde(default, flatten)]
    pub named: Named,
}

/// A device's name and the `.vork` label it chose, and when it gave them
/// (Unix seconds, 0: never): a later one replaces an earlier.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Named {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "is_zero", rename = "named")]
    pub at: u64,
    /// Its IPv4 address (ADR-0021), the same on every device: its derived
    /// one, or the next free where another device held that first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv4: Option<Ipv4Addr>,
    /// When it chose that address (Unix seconds).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub v4_at: u64,
}

impl Named {
    /// How new this is: its name's or its address's time, the later.
    fn fresh(&self) -> u64 {
        self.at.max(self.v4_at)
    }

    /// Times from a clock far ahead held back to `now` and a little.
    fn held_back(&self, now: u64) -> Named {
        Named { at: self.at.min(now + SKEW), v4_at: self.v4_at.min(now + SKEW), ..self.clone() }
    }
}

/// The first address from `from` up in `198.18.1.0`–`198.18.255.255` (the
/// devices' range, ADR-0021) that isn't in `taken`.
pub fn free_ipv4(from: Ipv4Addr, taken: &HashSet<Ipv4Addr>) -> Ipv4Addr {
    let lo = u32::from(Ipv4Addr::new(198, 18, 1, 0));
    let hi = u32::from(Ipv4Addr::new(198, 18, 255, 255));
    let start = u32::from(from).clamp(lo, hi);
    (start..=hi).chain(lo..start).map(Ipv4Addr::from).find(|a| a.octets()[3] != 0 && a.octets()[3] != 255 && !taken.contains(a)).unwrap_or(from)
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// The first of `base`, `base-2`, `base-3`… not in `taken` (at most 40
/// characters, as a label).
pub fn free_label(base: &str, taken: &std::collections::HashSet<String>) -> String {
    if !taken.contains(base) {
        return base.to_string();
    }
    (2..)
        .map(|n| {
            let suffix = format!("-{n}");
            let head: String = base.chars().take(40 - suffix.len()).collect();
            format!("{}{suffix}", head.trim_end_matches('-'))
        })
        .find(|l| !taken.contains(l))
        .expect("a free label")
}

impl Member {
    pub fn present(&self) -> bool {
        self.added > self.removed
    }
}

/// The most entries taken from another device at once.
pub const MAX_GROUP: usize = 512;
/// How far ahead of this node's clock another's times are believed.
const SKEW: u64 = 300;

pub fn parse(address: &str) -> Option<Hash> {
    hex::decode(address.trim()).ok()?.try_into().ok()
}

impl Links {
    pub fn open(dir: Option<&Path>) -> Links {
        let file = dir.map(|d| d.join("links.json"));
        let mut l: Links = file.as_ref().and_then(|f| std::fs::read_to_string(f).ok()).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        l.file = file;
        l
    }

    pub fn save(&self) {
        let Some(f) = &self.file else { return };
        if let Ok(j) = serde_json::to_vec_pretty(self) {
            let tmp = f.with_extension("tmp");
            let _ = std::fs::write(&tmp, j).and_then(|()| std::fs::rename(&tmp, f));
        }
    }

    /// Queues `op` to `address`, replacing whatever was queued for it.
    pub fn send(&mut self, address: &str, op: &str) {
        self.outbox.retain(|o| o.address != address);
        self.outbox.push(Outgoing { address: address.to_string(), op: op.to_string() });
    }

    pub fn delivered(&mut self, address: &str) {
        self.outbox.retain(|o| o.address != address);
    }

    pub fn is_pending(&self, address: &str) -> bool {
        self.pending.iter().any(|p| p == address)
    }

    pub fn forget(&mut self, address: &str) {
        self.pending.retain(|p| p != address);
        self.requests.retain(|r| r.address != address);
    }

    /// Linked (`present`) or unlinked here, now. It beats what was known,
    /// even if another device's clock ran ahead.
    pub fn mark(&mut self, address: &str, present: bool, now: u64) {
        let m = self.group.entry(address.to_string()).or_default();
        if present {
            m.added = now.max(m.removed + 1).max(m.added);
        } else {
            m.removed = now.max(m.added).max(m.removed);
        }
        self.group_rev += 1;
    }

    /// Makes the group agree with the devices in `vork.toml` (edited by hand,
    /// or a node from before groups): what's listed there is linked, what
    /// isn't is not. Old devices count as linked long ago.
    pub fn reconcile(&mut self, devices: &[String], now: u64) {
        for d in devices {
            match self.group.get(d) {
                None => {
                    self.group.insert(d.clone(), Member { added: 1, ..Default::default() });
                    self.group_rev += 1;
                }
                Some(m) if !m.present() => self.mark(d, true, now),
                _ => {}
            }
        }
        let gone: Vec<String> = self.group.iter().filter(|(a, m)| m.present() && !devices.contains(a)).map(|(a, _)| a.clone()).collect();
        for a in gone {
            self.mark(&a, false, now);
        }
    }

    /// Takes in what another device knows (never about `skip`: this node and
    /// the sender). Returns the devices that came or went: (address, present).
    pub fn merge(&mut self, theirs: &BTreeMap<String, Member>, skip: &[String], now: u64) -> Vec<(String, bool)> {
        let mut changed = Vec::new();
        for (a, m) in theirs.iter().take(MAX_GROUP) {
            if skip.contains(a) || parse(a).is_none() {
                continue;
            }
            let e = self.group.entry(a.clone()).or_default();
            let before = e.present();
            let mut new = Member { added: e.added.max(m.added.min(now + SKEW)), removed: e.removed.max(m.removed.min(now + SKEW)), named: e.named.clone() };
            let theirs = m.named.held_back(now);
            if theirs.fresh() > e.named.fresh() {
                new.named = theirs;
            }
            if new != *e {
                *e = new;
                self.group_rev += 1;
            }
            if e.present() != before {
                changed.push((a.clone(), e.present()));
            }
        }
        changed
    }

    /// What a device says of its own name and label (in its group message):
    /// it speaks for itself, so this replaces an earlier one.
    pub fn heard_from(&mut self, address: &str, named: &Named, now: u64) {
        let Some(e) = self.group.get_mut(address) else { return };
        let theirs = named.held_back(now);
        if theirs.fresh() > e.named.fresh() && (!theirs.label.is_empty() || theirs.ipv4.is_some()) {
            e.named = theirs;
            self.group_rev += 1;
        }
    }

    /// The labels the owner's devices (those present) hold, and who holds
    /// each: where two chose the same, the one that chose it first (then
    /// the lower address). This node's own is among them.
    pub fn claims(&self, my_address: &str) -> HashMap<String, String> {
        let mut all: Vec<(&str, u64, &str)> = self
            .others(my_address)
            .filter(|(_, n)| !n.label.is_empty())
            .map(|(a, n)| (n.label.as_str(), n.at, a))
            .collect();
        if !self.me.label.is_empty() {
            all.push((self.me.label.as_str(), self.me.at, my_address));
        }
        all.sort();
        let mut out = HashMap::new();
        for (label, _, a) in all {
            out.entry(label.to_string()).or_insert_with(|| a.to_string());
        }
        out
    }

    /// The IPv4 addresses the owner's devices (those present) chose, and who
    /// holds each, as for labels. This node's own is among them.
    pub fn ipv4_claims(&self, my_address: &str) -> HashMap<Ipv4Addr, String> {
        let mut all: Vec<(Ipv4Addr, u64, &str)> =
            self.others(my_address).filter_map(|(a, n)| Some((n.ipv4?, n.v4_at, a))).collect();
        if let Some(v4) = self.me.ipv4 {
            all.push((v4, self.me.v4_at, my_address));
        }
        all.sort();
        let mut out = HashMap::new();
        for (v4, _, a) in all {
            out.entry(v4).or_insert_with(|| a.to_string());
        }
        out
    }

    /// The other devices present, with what they said of themselves.
    fn others<'a>(&'a self, my_address: &'a str) -> impl Iterator<Item = (&'a str, &'a Named)> + 'a {
        self.group.iter().filter(move |(a, m)| m.present() && a.as_str() != my_address).map(|(a, m)| (a.as_str(), &m.named))
    }

    /// This node's own name and IPv4 address, as they are now: when its
    /// name changed (or it never had a label), or another device holds its
    /// label, it takes a free one; its IPv4 address is its `derived` one
    /// unless another device holds that (or a device that tells none, a node
    /// from before, derives it: `implicit`), then the next free. True if
    /// anything changed (the group is told).
    pub fn name_self(&mut self, my_address: &str, name: &str, derived: Ipv4Addr, implicit: &HashSet<Ipv4Addr>, now: u64) -> bool {
        let mut changed = false;
        // The label.
        let base = crate::dns::label(name);
        let lost = !self.me.label.is_empty() && self.claims(my_address).get(&self.me.label).is_some_and(|a| a != my_address);
        if self.me.name != name || lost || (self.me.label.is_empty() && !base.is_empty()) {
            let label = if base.is_empty() {
                String::new()
            } else if self.me.name == name && !lost && !self.me.label.is_empty() {
                self.me.label.clone()
            } else {
                // Free: not held by another device (this node's own old label is free to keep).
                let taken: HashSet<String> = self.claims(my_address).into_iter().filter(|(_, a)| a != my_address).map(|(l, _)| l).collect();
                free_label(&base, &taken)
            };
            self.me.name = name.to_string();
            self.me.label = label;
            self.me.at = now.max(self.me.at + 1);
            changed = true;
        }
        // The IPv4 address.
        let held: HashSet<Ipv4Addr> =
            self.ipv4_claims(my_address).into_iter().filter(|(_, a)| a != my_address).map(|(v, _)| v).chain(implicit.iter().copied()).collect();
        if self.me.ipv4.is_none_or(|v| held.contains(&v)) {
            self.me.ipv4 = Some(free_ipv4(derived, &held));
            self.me.v4_at = now.max(self.me.v4_at + 1);
            changed = true;
        }
        if changed {
            self.group_rev += 1;
        }
        changed
    }

    /// A Lite device's name, label and address, put in its entry for it by
    /// a full node that hears it (a Lite device keeps no group and can't say
    /// them itself): when its announced `name` isn't what its entry has, or
    /// its entry has no label or address yet. The label is chosen as a device
    /// chooses its own; the address is its derived one unless another device
    /// holds that. True if the entry changed (the group is told).
    pub fn name_for_lite(&mut self, address: &str, my_address: &str, name: &str, derived: Ipv4Addr, now: u64) -> bool {
        let Some(e) = self.group.get(address).filter(|m| m.present()) else { return false };
        let base = crate::dns::label(name);
        // Another device chose its label first: it gets another.
        let lost = !e.named.label.is_empty() && self.claims(my_address).get(&e.named.label).is_some_and(|a| a != address);
        if e.named.name == name && (base.is_empty() || !e.named.label.is_empty()) && e.named.ipv4.is_some() && !lost {
            return false;
        }
        let mut named = e.named.clone();
        if named.name != name || lost || (named.label.is_empty() && !base.is_empty()) {
            let taken: HashSet<String> = self.claims(my_address).into_iter().filter(|(_, a)| a != address).map(|(l, _)| l).collect();
            named.label = if base.is_empty() { String::new() } else { free_label(&base, &taken) };
            named.name = name.to_string();
            named.at = now.max(named.at + 1);
        }
        if named.ipv4.is_none() {
            let held: HashSet<Ipv4Addr> = self.ipv4_claims(my_address).into_iter().filter(|(_, a)| a != address).map(|(v, _)| v).collect();
            named.ipv4 = Some(free_ipv4(derived, &held));
            named.v4_at = now.max(named.v4_at + 1);
        }
        self.group.get_mut(address).expect("checked").named = named;
        self.group_rev += 1;
        true
    }

    /// Out of the owner's group (unlinked by one of its devices): nothing known any more.
    pub fn leave_group(&mut self) {
        self.group.clear();
        self.group_rev += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kept_and_queued() {
        let dir = std::env::temp_dir().join(format!("vork-links-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mut l = Links::open(Some(&dir));
        l.pending.push("aa".into());
        l.send("aa", "request");
        l.send("aa", "remove");
        assert_eq!(l.outbox.len(), 1);
        l.save();
        let mut l = Links::open(Some(&dir));
        assert!(l.is_pending("aa"));
        assert_eq!(l.outbox[0].op, "remove");
        l.delivered("aa");
        l.forget("aa");
        assert!(l.outbox.is_empty() && l.pending.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const C: &str = "cccccccccccccccccccccccccccccccc";

    /// `name_self` with the address derived from `me`'s and no older devices.
    fn name(l: &mut Links, me: &str, name: &str, now: u64) -> bool {
        l.name_self(me, name, crate::alias::derive(&parse(me).unwrap()), &HashSet::new(), now)
    }

    #[test]
    fn an_address_kept_and_one_derived_twice_put_right() {
        // A and B derive the same address (their first two bytes match).
        const A2: &str = "aaaa0000000000000000000000000000";
        let mut a = Links::default();
        a.mark(B, true, 10);
        let mut b = Links::default();
        b.mark(A2, true, 10);
        let same = Ipv4Addr::new(198, 18, 170, 170);
        assert!(a.name_self(A2, "a", same, &HashSet::new(), 100));
        assert!(b.name_self(B, "b", same, &HashSet::new(), 150));
        assert_eq!(a.me.ipv4, Some(same));
        // B hears that A chose it first: B takes the next free one.
        b.heard_from(A2, &a.me, 200);
        assert!(b.name_self(B, "b", same, &HashSet::new(), 200));
        assert_eq!(b.me.ipv4, Some(Ipv4Addr::new(198, 18, 170, 171)));
        // Its label (chosen at 150) is untouched by the address's time.
        assert_eq!(b.me.at, 150);
        // A hears B's: nothing changes for A.
        a.heard_from(B, &b.me, 200);
        assert!(!a.name_self(A2, "a", same, &HashSet::new(), 300));
        // A device from before derives it: a new one leaves it to that one.
        let mut c = Links::default();
        let held: HashSet<Ipv4Addr> = [same].into();
        c.name_self(C, "c", same, &held, 400);
        assert_eq!(c.me.ipv4, Some(Ipv4Addr::new(198, 18, 170, 171)));
    }

    #[test]
    fn a_device_of_a_device_is_one_too() {
        // The PC linked with the server; the phone with the server.
        let mut server = Links::default();
        server.mark(A, true, 100); // the PC
        server.mark(B, true, 200); // the phone
        let mut pc = Links::default();
        pc.mark(C, true, 100); // the server
        let came = pc.merge(&server.group, &[A.into(), C.into()], 300);
        assert_eq!(came, vec![(B.to_string(), true)]);
        // Heard again: nothing new.
        assert!(pc.merge(&server.group, &[A.into(), C.into()], 300).is_empty());
    }

    #[test]
    fn unlinked_anywhere_is_unlinked_everywhere_and_stays_so() {
        let mut pc = Links::default();
        pc.mark(B, true, 100);
        let mut server = Links::default();
        server.mark(B, true, 100);
        // The phone is unlinked on the PC; the server hears it.
        pc.mark(B, false, 500);
        assert_eq!(server.merge(&pc.group, &[], 500), vec![(B.to_string(), false)]);
        // A device that hadn't heard yet doesn't bring it back.
        let mut stale = Links::default();
        stale.mark(B, true, 100);
        assert!(server.merge(&stale.group, &[], 600).is_empty());
        assert!(!server.group[B].present());
        // Linked again later: back.
        server.mark(B, true, 700);
        assert_eq!(pc.merge(&server.group, &[], 700), vec![(B.to_string(), true)]);
    }

    #[test]
    fn a_clock_far_ahead_is_held_back() {
        let mut far = Links::default();
        far.mark(B, true, 10_000_000);
        let mut me = Links::default();
        me.merge(&far.group, &[], 1000);
        assert_eq!(me.group[B].added, 1000 + SKEW);
        // Unlinking here still wins over it.
        me.mark(B, false, 1000);
        assert!(!me.group[B].present());
    }

    #[test]
    fn reconciled_with_the_configuration() {
        let mut l = Links::default();
        l.mark(A, true, 100);
        l.reconcile(&[B.to_string()], 200);
        assert!(!l.group[A].present());
        assert_eq!(l.group[B], Member { added: 1, ..Default::default() });
    }

    #[test]
    fn a_name_travels_with_the_group_and_stays() {
        // Two Home Assistants: the first takes the name, the second a number.
        let mut ha1 = Links::default();
        ha1.mark(C, true, 10); // the server
        assert!(name(&mut ha1, A, "Home Assistant", 100));
        assert_eq!(ha1.me.label, "home-assistant");
        let mut server = Links::default();
        server.mark(A, true, 10);
        server.mark(B, true, 20);
        server.heard_from(A, &ha1.me, 100);
        let mut ha2 = Links::default();
        ha2.mark(C, true, 20);
        ha2.merge(&server.group, &[B.into(), C.into()], 200);
        assert!(name(&mut ha2, B, "Home Assistant", 200));
        assert_eq!(ha2.me.label, "home-assistant-2");
        server.heard_from(B, &ha2.me, 200);
        // Heard again unchanged: nothing new to tell.
        assert!(!name(&mut ha2, B, "Home Assistant", 300));
        // Whoever is offline, the names held stay as they are.
        assert_eq!(server.group[A].named.label, "home-assistant");
        assert_eq!(server.group[B].named.label, "home-assistant-2");
        // Passed on to a third device, through the server.
        let mut pc = Links::default();
        pc.mark(C, true, 30);
        pc.merge(&server.group, &[C.into()], 300);
        assert_eq!(pc.group[A].named.name, "Home Assistant");
        assert_eq!(pc.claims(C)["home-assistant-2"], B);
    }

    #[test]
    fn a_label_chosen_twice_goes_to_the_first() {
        let mut a = Links::default();
        a.mark(B, true, 10);
        name(&mut a, A, "pc", 100);
        let mut b = Links::default();
        b.mark(A, true, 10);
        name(&mut b, B, "pc", 150); // chose before it heard of A's
        b.heard_from(A, &a.me, 200);
        // B chose later: it takes another.
        assert!(name(&mut b, B, "pc", 200));
        assert_eq!(b.me.label, "pc-2");
        a.heard_from(B, &b.me, 200);
        assert!(!name(&mut a, A, "pc", 300));
        assert_eq!(a.me.label, "pc");
    }

    #[test]
    fn renamed_takes_a_new_label_and_frees_the_old() {
        let mut l = Links::default();
        name(&mut l, A, "laptop", 100);
        assert!(name(&mut l, A, "work laptop", 200));
        assert_eq!(l.me.label, "work-laptop");
        assert!(!l.claims(A).contains_key("laptop"));
    }

    #[test]
    fn older_nodes_read_the_group_and_newer_read_theirs() {
        let mut l = Links::default();
        l.mark(B, true, 100);
        l.group.get_mut(B).unwrap().named = Named { name: "Phone".into(), label: "phone".into(), at: 100, ipv4: Some(Ipv4Addr::new(198, 18, 7, 8)), v4_at: 100 };
        let j = serde_json::to_string(&l.group).unwrap();
        #[derive(serde::Deserialize)]
        struct Old {
            added: u64,
        }
        let old: BTreeMap<String, Old> = serde_json::from_str(&j).unwrap();
        assert_eq!(old[B].added, 100);
        let back: BTreeMap<String, Member> = serde_json::from_str(r#"{"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb":{"added":5,"removed":0}}"#).unwrap();
        assert_eq!(back[B].named, Named::default());
    }

    #[test]
    fn a_lite_device_named_for_it() {
        let mut pc = Links::default();
        pc.mark(B, true, 10); // the ESP32
        name(&mut pc, A, "pc", 100);
        let d = Ipv4Addr::new(198, 18, 187, 187);
        assert!(pc.name_for_lite(B, A, "ESP32 test", d, 200));
        assert_eq!((pc.group[B].named.label.as_str(), pc.group[B].named.ipv4), ("esp32-test", Some(d)));
        // Heard again: nothing to tell.
        assert!(!pc.name_for_lite(B, A, "ESP32 test", d, 300));
        // Kept for it while it's offline, and passed on.
        let mut server = Links::default();
        server.mark(B, true, 10);
        server.merge(&pc.group, &[], 300);
        assert_eq!(server.group[B].named.name, "ESP32 test");
        // Named like this node: it gets a number.
        let mut l = Links::default();
        l.mark(C, true, 10);
        name(&mut l, A, "pc", 100);
        l.name_for_lite(C, A, "pc", d, 200);
        assert_eq!(l.group[C].named.label, "pc-2");
    }

    #[test]
    fn free_labels() {
        let taken: std::collections::HashSet<String> = ["pc".to_string(), "pc-2".to_string()].into();
        assert_eq!(free_label("pc", &taken), "pc-3");
        assert_eq!(free_label("nas", &taken), "nas");
        assert_eq!(free_label(&"x".repeat(40), &[("x".repeat(40))].into()).len(), 40);
    }
}
