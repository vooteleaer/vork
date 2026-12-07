//! Nodes on the local network find each other by mDNS / DNS-SD (ADR-0023):
//! each registers `_vork._udp.local.` with its port and its WireGuard key in
//! TXT (`k`), and browses for the others. What's found is only a lead: the
//! node dials it, and the WireGuard handshake decides.
//!
//! Not on Haiku yet: mdns-sd needs IP_PKTINFO, which Haiku doesn't have.
//! There the node finds others through its connections and links only.

use std::net::SocketAddr;

pub const SERVICE: &str = "_vork._udp.local.";

/// A node found on the local network.
pub struct Found {
    pub key: [u8; 32],
    pub addrs: Vec<SocketAddr>,
}

#[cfg(not(target_os = "haiku"))]
pub use mdns_sd::ServiceDaemon;

/// Registers this node and browses for others; what's found arrives on `tx`.
/// Keep the daemon while it should run (dropping it doesn't stop it: call `shutdown`).
#[cfg(not(target_os = "haiku"))]
pub fn start(name: &str, x_pub: &[u8; 32], port: u16, tx: tokio::sync::mpsc::Sender<Found>) -> anyhow::Result<ServiceDaemon> {
    use mdns_sd::{ServiceEvent, ServiceInfo};
    use std::net::IpAddr;
    let mdns = ServiceDaemon::new()?;
    let key = hex::encode(x_pub);
    let info = ServiceInfo::new(SERVICE, name, &format!("vork-{name}.local."), "", port, &[("k", key.as_str()), ("v", "0")][..])?.enable_addr_auto();
    mdns.register(info)?;
    let rx = mdns.browse(SERVICE)?;
    let mine = *x_pub;
    std::thread::Builder::new().name("vork-mdns".into()).spawn(move || {
        while let Ok(ev) = rx.recv() {
            let ServiceEvent::ServiceResolved(s) = ev else { continue };
            let Some(key) = s.get_property_val_str("k").and_then(|k| hex::decode(k).ok()).and_then(|k| <[u8; 32]>::try_from(k).ok()) else { continue };
            if key == mine {
                continue;
            }
            let port = s.get_port();
            let mut addrs: Vec<SocketAddr> = s
                .get_addresses()
                .iter()
                .map(|a| a.to_ip_addr())
                // Link-local IPv6 needs its interface: not dialed.
                .filter(|ip| !matches!(ip, IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80))
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
            addrs.sort_by_key(|a| !a.is_ipv4());
            if !addrs.is_empty() && tx.blocking_send(Found { key, addrs }).is_err() {
                return;
            }
        }
    })?;
    Ok(mdns)
}

/// A service one of the owner's devices asks to be made known on this
/// node's local network for it (a vØrk Lite device's native API, so Home
/// Assistant here finds it as it finds a device on its own LAN): announced
/// at the device's vØrk address, which this node's interface reaches.
#[derive(Clone, PartialEq, Debug)]
pub struct Proxied {
    /// `_esphomelib._tcp` and the like.
    pub kind: String,
    pub name: String,
    pub port: u16,
    pub txt: Vec<(String, String)>,
}

impl Proxied {
    /// From a device's paths answer (`mdns`): at most four, of plain DNS-SD types.
    pub fn list(v: &serde_json::Value) -> Vec<Proxied> {
        let plain = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        v["mdns"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| {
                let kind = x["type"].as_str()?;
                let (service, proto) = kind.split_once('.')?;
                let name = x["name"].as_str()?;
                let port = u16::try_from(x["port"].as_u64()?).ok()?;
                if !service.starts_with('_') || !plain(&service[1..], 15) || !matches!(proto, "_tcp" | "_udp") || !plain(name, 63) {
                    return None;
                }
                let txt = x["txt"]
                    .as_object()
                    .map(|o| o.iter().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string()))).filter(|(k, v)| k.len() <= 32 && v.len() <= 200).take(16).collect())
                    .unwrap_or_default();
                Some(Proxied { kind: kind.to_string(), name: name.to_string(), port, txt })
            })
            .take(4)
            .collect()
    }
}

/// Whether `name` of `kind` is announced on the local network by the device
/// itself (not by a node for it, at a vØrk address): a device on this node's
/// own network needs no announcing for it. Asks for the kind every minute.
#[cfg(not(target_os = "haiku"))]
pub fn native(_mdns: &ServiceDaemon, kind: &str, name: &str) -> bool {
    proxy::native(kind, name)
}

#[cfg(target_os = "haiku")]
pub fn native(_mdns: &ServiceDaemon, _kind: &str, _name: &str) -> bool {
    false
}

/// Whether `ip` is on one of this machine's own IPv4 networks (not vØrk's):
/// a device reached there announces its services here itself. Its own
/// announcement can't always be seen (a program that finds the name taken,
/// by a node's announcement for it, doesn't announce at all), so a device on
/// the same network is never announced for.
#[cfg(not(target_os = "haiku"))]
pub fn on_local_network(ip: std::net::IpAddr) -> bool {
    let std::net::IpAddr::V4(ip) = ip else { return false };
    if_addrs::get_if_addrs().unwrap_or_default().into_iter().any(|i| match i.addr {
        if_addrs::IfAddr::V4(a) if !a.ip.is_loopback() && !crate::alias::in_range(a.ip) => {
            let m = u32::from(a.netmask);
            m != 0 && u32::from(a.ip) & m == u32::from(ip) & m
        }
        _ => false,
    })
}

#[cfg(target_os = "haiku")]
pub fn on_local_network(_ip: std::net::IpAddr) -> bool {
    false
}

/// A service of a kind this node shares (`mdns_share`), announced on the
/// local network by a program on this machine: its port and TXT.
#[cfg(not(target_os = "haiku"))]
type Here = std::collections::HashMap<String, (u16, Vec<(String, String)>)>;

/// The services of each shared kind on this machine, by instance name.
#[cfg(not(target_os = "haiku"))]
static SHARED: std::sync::Mutex<Option<std::collections::HashMap<String, Here>>> = std::sync::Mutex::new(None);

/// Whether an address is this machine's own outside vØrk (its LAN address):
/// a service announced there runs here. One at a vØrk address is another
/// node announcing a device's service for it, never shared again.
#[cfg(not(target_os = "haiku"))]
fn here(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    let ours = match ip {
        IpAddr::V4(v) => !v.is_loopback() && !v.is_unspecified() && !crate::alias::in_range(v),
        // Not link-local (needs its interface) nor fd00::/8 (vØrk's own addresses live there).
        IpAddr::V6(v) => !v.is_loopback() && !v.is_unspecified() && v.segments()[0] & 0xffc0 != 0xfe80 && v.segments()[0] & 0xff00 != 0xfd00,
    };
    ours && std::net::UdpSocket::bind(std::net::SocketAddr::new(ip, 0)).is_ok()
}

/// The services of the kinds in `kinds` that programs on this machine
/// announce on the local network, for the owner's devices to announce on
/// theirs at this node's vØrk address (as a Lite device asks for its own):
/// the `mdns` list of a paths answer. Watches each kind from the first time
/// it's asked, so the first answer may come empty.
#[cfg(not(target_os = "haiku"))]
pub fn shared(mdns: &ServiceDaemon, kinds: &[String]) -> Vec<serde_json::Value> {
    let mut g = SHARED.lock().unwrap();
    let all = g.get_or_insert_with(Default::default);
    let mut out = Vec::new();
    for kind in kinds {
        if !all.contains_key(kind) {
            all.insert(kind.clone(), Default::default());
            if let Ok(rx) = mdns.browse(&format!("{kind}.local.")) {
                let kind = kind.clone();
                let suffix = format!(".{kind}.local.");
                let _ = std::thread::Builder::new().name("vork-mdns-share".into()).spawn(move || {
                    while let Ok(ev) = rx.recv() {
                        let mut g = SHARED.lock().unwrap();
                        let Some(e) = g.as_mut().and_then(|a| a.get_mut(&kind)) else { continue };
                        match ev {
                            mdns_sd::ServiceEvent::ServiceResolved(s) => {
                                let Some(name) = s.get_fullname().strip_suffix(&suffix) else { continue };
                                if s.get_addresses().iter().any(|a| here(a.to_ip_addr())) {
                                    let txt = s.get_properties().iter().map(|p| (p.key().to_string(), p.val_str().to_string())).collect();
                                    e.insert(name.to_string(), (s.get_port(), txt));
                                } else {
                                    e.remove(name);
                                }
                            }
                            mdns_sd::ServiceEvent::ServiceRemoved(_, full) => {
                                if let Some(name) = full.strip_suffix(&suffix) {
                                    e.remove(name);
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        }
        let mut names: Vec<_> = all.get(kind).into_iter().flatten().collect();
        names.sort_by(|a, b| a.0.cmp(b.0));
        for (name, (port, txt)) in names {
            let txt: serde_json::Map<String, serde_json::Value> = txt.iter().map(|(k, v)| (k.clone(), v.clone().into())).collect();
            out.push(serde_json::json!({ "type": kind, "name": name, "port": port, "txt": txt }));
        }
    }
    out
}

#[cfg(target_os = "haiku")]
pub fn shared(_mdns: &ServiceDaemon, _kinds: &[String]) -> Vec<serde_json::Value> {
    Vec::new()
}

/// Announces a service of one of the owner's devices; its full name, to withdraw it.
#[cfg(not(target_os = "haiku"))]
pub fn announce(_mdns: &ServiceDaemon, s: &Proxied, ip: std::net::Ipv4Addr) -> Option<String> {
    proxy::add(s.clone(), ip)
}

#[cfg(not(target_os = "haiku"))]
pub fn withdraw(_mdns: &ServiceDaemon, full: &str) {
    proxy::remove(full);
}

/// The responder for devices' services. mdns-sd sends an address only on an
/// interface whose subnet holds it, and a device's vØrk address (198.18/15)
/// is in none, so it never announced them; these records are sent by hand:
/// on each IPv4 interface outside vØrk, every minute, in answer to queries
/// for them, and with TTL 0 when withdrawn. Programs on this machine (Home
/// Assistant, Music Assistant) get them through multicast loopback; others
/// on the network see them too, and reach the address if they route
/// 198.18/15 through this node.
#[cfg(not(target_os = "haiku"))]
mod proxy {
    use super::Proxied;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
    const TTL: u32 = 120;
    const AGAIN: Duration = Duration::from_secs(60);

    struct Entry {
        s: Proxied,
        ip: Ipv4Addr,
        sent: Option<Instant>,
    }

    /// By full name (`name._kind._tcp.local`).
    static ENTRIES: Mutex<Option<HashMap<String, Entry>>> = Mutex::new(None);
    static SOCK: OnceLock<Option<UdpSocket>> = OnceLock::new();
    /// Instances (full name, lowercase) the devices themselves announced here, when last heard.
    static NATIVE: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);
    /// Kinds asked for, and when.
    static ASKED: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);
    /// How long a device heard announcing itself counts as being here.
    const NATIVE_FOR: Duration = Duration::from_secs(600);

    /// Whether the device announces this instance on the network itself
    /// lately; asks for its kind every minute (everyone holding one answers).
    pub fn native(kind: &str, name: &str) -> bool {
        let Some(sock) = sock() else { return false };
        let (due, first) = {
            let mut g = ASKED.lock().unwrap();
            let a = g.get_or_insert_with(Default::default);
            let first = !a.contains_key(kind);
            let due = a.get(kind).is_none_or(|t| t.elapsed() >= AGAIN);
            if due {
                a.insert(kind.to_string(), Instant::now());
            }
            (due, first)
        };
        if due {
            let mut q = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            put_name(&mut q, &format!("{kind}.local"));
            q.extend_from_slice(&[0, 12, 0, 1]);
            send(sock, &q);
        }
        // Not known before the first answers: asked again on the next round.
        if first {
            return true;
        }
        let f = format!("{name}.{kind}.local").to_ascii_lowercase();
        NATIVE.lock().unwrap().as_ref().and_then(|n| n.get(&f)).is_some_and(|t| t.elapsed() < NATIVE_FOR)
    }

    /// From a response: the instances announced by the devices themselves:
    /// an SRV record whose host isn't the instance's name (a node's own
    /// record's), or whose host has an address outside vØrk.
    pub(super) fn natives(p: &[u8]) -> Vec<String> {
        let Some(recs) = answers(p) else { return vec![] };
        let mut out = Vec::new();
        for (name, kind, at, _) in &recs {
            if *kind != 33 {
                continue;
            }
            let Some((target, _)) = read_name(p, at + 6) else { continue };
            let instance = name.split('.').next().unwrap_or_default();
            let ours = target == format!("{instance}.local");
            let outside = recs.iter().any(|(n, k, at, len)| *n == target && *k == 1 && *len == 4 && !crate::alias::in_range(Ipv4Addr::new(p[*at], p[at + 1], p[at + 2], p[at + 3])));
            if !ours || outside {
                out.push(name.clone());
            }
        }
        out
    }

    /// A response's records: name, type, where the data starts, its length.
    fn answers(p: &[u8]) -> Option<Vec<(String, u16, usize, usize)>> {
        if p.len() < 12 || p[2] & 0x80 == 0 {
            return None;
        }
        let count = |i: usize| u16::from_be_bytes([p[i], p[i + 1]]) as usize;
        let mut at = 12;
        for _ in 0..count(4) {
            at = read_name(p, at)?.1 + 4;
        }
        let mut out = Vec::new();
        for _ in 0..(count(6) + count(8) + count(10)).min(64) {
            let (name, next) = read_name(p, at)?;
            let head = p.get(next..next + 10)?;
            let kind = u16::from_be_bytes([head[0], head[1]]);
            let len = u16::from_be_bytes([head[8], head[9]]) as usize;
            let data = next + 10;
            p.get(data..data + len)?;
            out.push((name, kind, data, len));
            at = data + len;
        }
        Some(out)
    }

    fn full(s: &Proxied) -> String {
        format!("{}.{}.local", s.name, s.kind)
    }

    pub fn add(s: Proxied, ip: Ipv4Addr) -> Option<String> {
        let sock = sock()?;
        let f = full(&s);
        let pkt = records(&s, ip, TTL);
        ENTRIES.lock().unwrap().get_or_insert_with(Default::default).insert(f.clone(), Entry { s, ip, sent: Some(Instant::now()) });
        send(sock, &pkt);
        Some(f)
    }

    pub fn remove(f: &str) {
        let gone = ENTRIES.lock().unwrap().as_mut().and_then(|e| e.remove(f));
        if let (Some(e), Some(sock)) = (gone, sock()) {
            // The device announcing itself here holds the same PTR and TXT:
            // only this node's own SRV and address go.
            let here = NATIVE.lock().unwrap().as_ref().and_then(|n| n.get(&f.to_ascii_lowercase())).is_some_and(|t| t.elapsed() < NATIVE_FOR);
            send(sock, &records_of(&e.s, e.ip, 0, !here));
        }
    }

    /// The IPv4 addresses of the interfaces to announce on: not loopback, not vØrk's own.
    fn interfaces() -> Vec<Ipv4Addr> {
        let mut v: Vec<Ipv4Addr> = if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|i| match i.ip() {
                std::net::IpAddr::V4(a) if !a.is_loopback() && !crate::alias::in_range(a) => Some(a),
                _ => None,
            })
            .collect();
        v.sort();
        v.dedup();
        v
    }

    fn send(sock: &UdpSocket, pkt: &[u8]) {
        let s2 = socket2::SockRef::from(sock);
        for a in interfaces() {
            let _ = s2.join_multicast_v4(&GROUP, &a);
            if s2.set_multicast_if_v4(&a).is_ok() {
                let _ = sock.send_to(pkt, SocketAddrV4::new(GROUP, 5353));
            }
        }
    }

    fn sock() -> Option<&'static UdpSocket> {
        SOCK.get_or_init(|| {
            use socket2::{Domain, Protocol, Socket, Type};
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).ok()?;
            s.set_reuse_address(true).ok()?;
            #[cfg(unix)]
            unsafe {
                use std::os::fd::AsRawFd;
                let one: libc::c_int = 1;
                libc::setsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEPORT, &one as *const _ as *const libc::c_void, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            }
            s.bind(&SocketAddr::from(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 5353)).into()).ok()?;
            let _ = s.set_multicast_loop_v4(true);
            let _ = s.set_multicast_ttl_v4(255);
            let sock: UdpSocket = s.into();
            let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
            let rx = sock.try_clone().ok()?;
            std::thread::Builder::new().name("vork-mdns-proxy".into()).spawn(move || serve(rx)).ok()?;
            Some(sock)
        })
        .as_ref()
    }

    /// Answers queries for the services and their hosts, and sends them again every minute.
    fn serve(sock: UdpSocket) {
        let mut buf = [0u8; 9000];
        loop {
            let mut due: Vec<(String, Vec<u8>)> = Vec::new();
            if let Ok((n, _)) = sock.recv_from(&mut buf) {
                let seen = natives(&buf[..n]);
                if !seen.is_empty() {
                    let mut g = NATIVE.lock().unwrap();
                    let m = g.get_or_insert_with(Default::default);
                    m.retain(|_, t| t.elapsed() < NATIVE_FOR);
                    for f in seen {
                        m.insert(f, Instant::now());
                    }
                }
                if let Some(qs) = questions(&buf[..n]) {
                    let g = ENTRIES.lock().unwrap();
                    for (f, e) in g.iter().flatten() {
                        let kind = format!("{}.local", e.s.kind).to_ascii_lowercase();
                        let host = format!("{}.local", e.s.name).to_ascii_lowercase();
                        if qs.iter().any(|q| *q == kind || *q == f.to_ascii_lowercase() || *q == host) {
                            due.push((f.clone(), records(&e.s, e.ip, TTL)));
                        }
                    }
                }
            }
            {
                let mut g = ENTRIES.lock().unwrap();
                for (f, e) in g.iter_mut().flatten() {
                    // An answer at most once a second; an announcement every minute.
                    let asked = due.iter().any(|(d, _)| d == f);
                    let last = e.sent.map_or(Duration::MAX, |t| t.elapsed());
                    if (asked && last >= Duration::from_secs(1)) || last >= AGAIN {
                        e.sent = Some(Instant::now());
                        if !asked {
                            due.push((f.clone(), records(&e.s, e.ip, TTL)));
                        }
                    } else if asked {
                        due.retain(|(d, _)| d != f);
                    }
                }
            }
            for (_, pkt) in due {
                send(&sock, &pkt);
            }
        }
    }

    fn put_name(out: &mut Vec<u8>, name: &str) {
        for l in name.trim_end_matches('.').split('.') {
            let l = &l.as_bytes()[..l.len().min(63)];
            out.push(l.len() as u8);
            out.extend_from_slice(l);
        }
        out.push(0);
    }

    fn put_record(out: &mut Vec<u8>, name: &str, kind: u16, flush: bool, ttl: u32, rdata: &[u8]) {
        put_name(out, name);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&(if flush { 0x8001u16 } else { 1 }).to_be_bytes());
        out.extend_from_slice(&ttl.to_be_bytes());
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(rdata);
    }

    /// A response with the service's PTR, SRV, TXT and its host's A record.
    pub(super) fn records(s: &Proxied, ip: Ipv4Addr, ttl: u32) -> Vec<u8> {
        records_of(s, ip, ttl, true)
    }

    /// The same, without the PTR and TXT records unless `all`.
    fn records_of(s: &Proxied, ip: Ipv4Addr, ttl: u32, all: bool) -> Vec<u8> {
        let f = full(s);
        let host = format!("{}.local", s.name);
        let mut out = vec![0, 0, 0x84, 0, 0, 0, 0, if all { 4 } else { 2 }, 0, 0, 0, 0];
        if all {
            let mut ptr = Vec::new();
            put_name(&mut ptr, &f);
            put_record(&mut out, &format!("{}.local", s.kind), 12, false, ttl, &ptr);
        }
        let mut srv = vec![0, 0, 0, 0];
        srv.extend_from_slice(&s.port.to_be_bytes());
        put_name(&mut srv, &host);
        put_record(&mut out, &f, 33, true, ttl, &srv);
        let mut txt = Vec::new();
        for (k, v) in &s.txt {
            let kv = format!("{k}={v}");
            let kv = &kv.as_bytes()[..kv.len().min(255)];
            txt.push(kv.len() as u8);
            txt.extend_from_slice(kv);
        }
        if txt.is_empty() {
            txt.push(0);
        }
        if all {
            put_record(&mut out, &f, 16, true, ttl, &txt);
        }
        put_record(&mut out, &host, 1, true, ttl, &ip.octets());
        out
    }

    /// The names asked in a query (lowercase, without the final dot); None for a response.
    pub(super) fn questions(p: &[u8]) -> Option<Vec<String>> {
        if p.len() < 12 || p[2] & 0x80 != 0 {
            return None;
        }
        let n = u16::from_be_bytes([p[4], p[5]]) as usize;
        let mut at = 12;
        let mut out = Vec::new();
        for _ in 0..n.min(32) {
            let (name, next) = read_name(p, at)?;
            out.push(name);
            at = next + 4;
            if at > p.len() {
                return None;
            }
        }
        Some(out)
    }

    /// A name at `at`, following compression pointers; and where the next field starts.
    fn read_name(p: &[u8], mut at: usize) -> Option<(String, usize)> {
        let mut labels: Vec<String> = Vec::new();
        let mut end = None;
        for _ in 0..64 {
            let len = *p.get(at)? as usize;
            if len == 0 {
                return Some((labels.join(".").to_ascii_lowercase(), end.unwrap_or(at + 1)));
            }
            if len & 0xc0 == 0xc0 {
                let to = ((len & 0x3f) << 8) | *p.get(at + 1)? as usize;
                end.get_or_insert(at + 2);
                at = to;
                continue;
            }
            labels.push(String::from_utf8_lossy(p.get(at + 1..at + 1 + len)?).into_owned());
            at += 1 + len;
        }
        None
    }
}

#[cfg(target_os = "haiku")]
pub fn announce(_mdns: &ServiceDaemon, _s: &Proxied, _ip: std::net::Ipv4Addr) -> Option<String> {
    None
}

#[cfg(target_os = "haiku")]
pub fn withdraw(_mdns: &ServiceDaemon, _full: &str) {}

/// Haiku: no local network discovery yet.
#[cfg(target_os = "haiku")]
#[derive(Clone)]
pub struct ServiceDaemon;

#[cfg(target_os = "haiku")]
impl ServiceDaemon {
    pub fn shutdown(&self) -> Result<(), ()> {
        Ok(())
    }
}

#[cfg(target_os = "haiku")]
pub fn start(_name: &str, _x_pub: &[u8; 32], _port: u16, _tx: tokio::sync::mpsc::Sender<Found>) -> anyhow::Result<ServiceDaemon> {
    anyhow::bail!("not available on Haiku yet")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxied_from_a_paths_answer() {
        let v: serde_json::Value = serde_json::from_str(
            r#"{"paths":[],"mdns":[
                {"type":"_esphomelib._tcp","name":"esp32s3-vork","port":6053,"txt":{"mac":"aca7043c28d8","version":"2026.7.4"}},
                {"type":"_bad","name":"x","port":1},
                {"type":"_http._tcp","name":"no spaces","port":80}]}"#,
        )
        .unwrap();
        let l = Proxied::list(&v);
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].kind, "_esphomelib._tcp");
        assert_eq!(l[0].port, 6053);
        assert!(l[0].txt.contains(&("mac".into(), "aca7043c28d8".into())));
    }

    #[test]
    fn proxied_records_and_queries() {
        let s = Proxied { kind: "_sendspin._tcp".into(), name: "player".into(), port: 8928, txt: vec![("path".into(), "/sendspin".into())] };
        let r = proxy::records(&s, "198.18.246.233".parse().unwrap(), 120);
        assert_eq!(&r[6..8], &[0, 4]);
        assert!(r.windows(4).any(|w| w == [198, 18, 246, 233]));
        assert!(r.windows(15).any(|w| w == b"\x0epath=/sendspin"));
        // A response is no query.
        assert_eq!(proxy::questions(&r), None);
        // A query for the type, then one using a compression pointer to it.
        let mut q = vec![0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x09_sendspin\x04_tcp\x05local\x00\x00\x0c\x00\x01");
        q.extend_from_slice(b"\x06PLAYER\xc0\x0c\x00\x21\x80\x01");
        assert_eq!(proxy::questions(&q).unwrap(), vec!["_sendspin._tcp.local".to_string(), "player._sendspin._tcp.local".to_string()]);
        // A node's own records are no device's; the device's own are.
        assert!(proxy::natives(&r).is_empty());
        let mut lite = s.clone();
        lite.name = "esp".into();
        let mut d = proxy::records(&lite, "10.10.20.5".parse().unwrap(), 120);
        assert_eq!(proxy::natives(&d), vec!["esp._sendspin._tcp.local".to_string()]);
        // Another host for the same instance: the device itself.
        d = proxy::records(&s, "198.18.246.233".parse().unwrap(), 120);
        while let Some(at) = d.windows(14).position(|w| w == b"\x06player\x05local\x00") {
            d.splice(at..at + 7, b"\x06sdream".iter().copied());
        }
        assert_eq!(proxy::natives(&d).len(), 1);
    }

    #[test]
    fn vork_and_loopback_addresses_are_not_here() {
        for a in ["127.0.0.1", "198.18.246.233", "0.0.0.0", "::1", "fdf6:e947::1", "fe80::1", "192.0.2.1"] {
            assert!(!here(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn own_networks_but_not_vork_or_loopback() {
        for a in ["127.0.0.1", "198.18.246.233", "fd00::1"] {
            assert!(!on_local_network(a.parse().unwrap()), "{a}");
        }
        // The machine's own LAN address (if it has one) is on its network.
        if let Some(a) = if_addrs::get_if_addrs().unwrap_or_default().into_iter().find_map(|i| match i.addr {
            if_addrs::IfAddr::V4(a) if !a.ip.is_loopback() && !crate::alias::in_range(a.ip) && u32::from(a.netmask) != 0 => Some(a.ip),
            _ => None,
        }) {
            assert!(on_local_network(a.into()), "{a}");
        }
    }
}
