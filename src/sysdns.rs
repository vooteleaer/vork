//! The machine's resolver pointed at the node where systemd-resolved isn't
//! there to send it only `.vork` (ADR-0025 addendum): the node's resolver
//! first in /etc/resolv.conf, the machine's own servers after it. The node
//! answers `.vork` itself and passes other names on to those servers. When the
//! node isn't running, `fd00::53` has no route and the system's resolver goes
//! straight on to the next server, so names never depend on the node.
//!
//! The machine's own file is kept in the state directory and put back when
//! the node stops (and by `vork dns-restore`, the service's stop step, after a
//! crash). A DHCP client that writes the file again is followed: its servers
//! become the ones names are passed on to, and the node's line goes first again.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

const FILE: &str = "/etc/resolv.conf";
/// The file kept, in the state directory.
const SAVED: &str = "resolv.conf.vork-saved";
/// The first line of the node's file: how it's told from others.
const MARK: &str = "# vØrk: .vork names from the node at fd00::53; it passes other names on to the servers after it.";
const NOTE: &str = "# vØrk: the machine's own file is put back when the node stops.";

/// The node's place in the machine's resolver, while it has one.
pub struct SystemNames {
    saved: PathBuf,
    /// Where names outside `.vork` are passed on.
    pub upstream: Vec<SocketAddr>,
}

fn ours(text: &str) -> bool {
    text.lines().any(|l| l.trim() == MARK)
}

/// A file another program keeps for itself: Tailscale's (its MagicDNS
/// address); systemd-resolved's stub, whose own way is used instead.
fn foreign(text: &str) -> Option<&'static str> {
    let servers = crate::exit::resolvers_in(text);
    if text.contains("tailscale") || servers.iter().any(|s| s.ip() == IpAddr::from([100, 100, 100, 100])) {
        return Some("Tailscale keeps this machine's names");
    }
    if !servers.is_empty() && servers.iter().all(|s| s.ip() == IpAddr::from([127, 0, 0, 53])) {
        return Some("it points at systemd-resolved, which didn't take .vork");
    }
    None
}

/// The node's file made from the machine's: its server first, then (glibc
/// reads three) two of the machine's, the rest as it was. One second per
/// server that doesn't answer, and no `rotate`, which would spread names
/// over all of them.
pub fn rewrite(orig: &str) -> String {
    let mut out = format!("{MARK}\n{NOTE}\nnameserver {}\n", crate::dns::ADDR);
    let (mut servers, mut options) = (0, false);
    for line in orig.lines() {
        let t = line.trim();
        if t.starts_with("# vØrk:") {
            continue;
        }
        if let Some(rest) = t.strip_prefix("nameserver") {
            if rest.trim().parse::<IpAddr>().is_ok_and(|ip| ip == IpAddr::V6(crate::dns::ADDR)) {
                continue;
            }
            servers += 1;
            if servers > 2 {
                continue;
            }
        } else if let Some(rest) = t.strip_prefix("options") {
            let mut opts: Vec<&str> = rest.split_whitespace().filter(|o| *o != "rotate").collect();
            if !opts.iter().any(|o| o.starts_with("timeout:")) {
                opts.push("timeout:1");
            }
            out.push_str(&format!("options {}\n", opts.join(" ")));
            options = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !options {
        out.push_str("options timeout:1\n");
    }
    out
}

/// The machine's file again from the node's, when the kept one is gone:
/// the node's lines left out.
fn strip(text: &str) -> String {
    text.lines()
        .filter(|l| !l.trim().starts_with("# vØrk:"))
        .filter(|l| !l.trim().strip_prefix("nameserver").is_some_and(|a| a.trim().parse::<IpAddr>().is_ok_and(|ip| ip == IpAddr::V6(crate::dns::ADDR))))
        .map(|l| format!("{l}\n"))
        .collect()
}

fn write(text: &str) -> Result<(), String> {
    // In place, as DHCP clients do: a symlink stays, and so does the bind
    // mount the service's sandbox makes of the file.
    std::fs::write(FILE, text).map_err(|e| {
        if e.raw_os_error() == Some(libc::EROFS) {
            format!("{FILE} can't be written here (a systemd service needs ReadWritePaths=-{FILE})")
        } else {
            format!("{FILE}: {e}")
        }
    })
}

impl SystemNames {
    /// The node put first in the machine's resolver.
    pub fn take(state: &Path) -> Result<SystemNames, String> {
        let text = std::fs::read_to_string(FILE).map_err(|e| format!("{FILE}: {e}"))?;
        let saved = state.join(SAVED);
        // A run that didn't end cleanly left the node's file: the kept one is the machine's.
        let orig = if ours(&text) { std::fs::read_to_string(&saved).unwrap_or_else(|_| strip(&text)) } else { text };
        if let Some(why) = foreign(&orig) {
            return Err(format!("{FILE} left as it is: {why}"));
        }
        let upstream = crate::exit::resolvers_in(&orig);
        if upstream.is_empty() {
            return Err(format!("{FILE} names no servers to pass other names on to; left as it is"));
        }
        std::fs::write(&saved, &orig).map_err(|e| format!("{}: {e}", saved.display()))?;
        write(&rewrite(&orig))?;
        Ok(SystemNames { saved, upstream })
    }

    /// The file looked at again (every few seconds): written by someone else
    /// (a DHCP client), it's taken again with their servers. A message for
    /// the log when something changed; None (dropped) when another program
    /// (Tailscale) has taken it.
    pub fn check(&mut self) -> (bool, Option<String>) {
        let Ok(text) = std::fs::read_to_string(FILE) else { return (true, None) };
        if ours(&text) {
            return (true, None);
        }
        if let Some(why) = foreign(&text) {
            let _ = std::fs::remove_file(&self.saved);
            return (false, Some(format!("names: {FILE} rewritten, {why}: left to it")));
        }
        let servers = crate::exit::resolvers_in(&text);
        if !servers.is_empty() {
            self.upstream = servers;
        }
        let _ = std::fs::write(&self.saved, &text);
        let msg = match write(&rewrite(&text)) {
            Ok(()) => format!("names: {FILE} was written again (DHCP?): .vork asked of {} first again, other names passed on to {}", crate::dns::ADDR, list(&self.upstream)),
            Err(e) => format!("names: {FILE} was written again, and can't be taken back: {e}"),
        };
        (true, Some(msg))
    }

    /// The machine's file put back (the node stopping).
    pub fn restore(&self) {
        let _ = restore_at(self.saved.parent().unwrap_or(Path::new(".")));
    }
}

/// The machine's file put back if the node's is there (also `vork dns-restore`).
pub fn restore_at(state: &Path) -> Result<bool, String> {
    let text = std::fs::read_to_string(FILE).map_err(|e| format!("{FILE}: {e}"))?;
    if !ours(&text) {
        return Ok(false);
    }
    let saved = state.join(SAVED);
    let orig = std::fs::read_to_string(&saved).unwrap_or_else(|_| strip(&text));
    write(&orig)?;
    let _ = std::fs::remove_file(&saved);
    Ok(true)
}

pub fn list(servers: &[SocketAddr]) -> String {
    servers.iter().map(|a| a.ip().to_string()).collect::<Vec<_>>().join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    const DHCP: &str = "# Generated by dhclient\ndomain lan\nsearch lan\nnameserver 10.10.20.1\nnameserver 10.10.10.1\nnameserver 9.9.9.9\n";

    #[test]
    fn node_first_then_two_of_the_machines() {
        let r = rewrite(DHCP);
        let servers: Vec<&str> = r.lines().filter_map(|l| l.strip_prefix("nameserver ")).collect();
        assert_eq!(servers, ["fd00::53", "10.10.20.1", "10.10.10.1"]);
        assert!(ours(&r));
        assert!(r.contains("search lan\n") && r.contains("options timeout:1\n"));
        // Passed on to the machine's servers, never to itself.
        assert_eq!(crate::exit::resolvers_in(&r).len(), 2);
        assert!(crate::exit::resolvers_in(&r).iter().all(|s| s.ip() != IpAddr::V6(crate::dns::ADDR)));
    }

    #[test]
    fn options_kept_but_rotate() {
        let r = rewrite("nameserver 1.1.1.1\noptions rotate edns0 timeout:3\n");
        assert!(r.contains("options edns0 timeout:3\n"));
        assert_eq!(r.matches("options").count(), 1);
    }

    #[test]
    fn taken_twice_is_the_same() {
        let once = rewrite(DHCP);
        assert_eq!(rewrite(&once), once);
    }

    #[test]
    fn stripped_back() {
        let s = strip(&rewrite("nameserver 10.0.0.1\n"));
        assert_eq!(crate::exit::resolvers_in(&s), vec!["10.0.0.1:53".parse::<SocketAddr>().unwrap()]);
        assert!(!ours(&s));
    }

    #[test]
    fn others_files_left_alone() {
        assert!(foreign("# resolv.conf(5) file generated by tailscale\nnameserver 100.100.100.100\n").is_some());
        assert!(foreign("nameserver 127.0.0.53\noptions edns0 trust-ad\n").is_some());
        assert!(foreign(DHCP).is_none());
        assert!(foreign("nameserver 127.0.0.1\n").is_none());
    }
}
