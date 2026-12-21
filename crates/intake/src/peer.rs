//! Producer peer authentication on the intake socket (cut 2.2, J5).
//!
//! The intake socket file's mode is the first gate (mode 0660, the producers' group).
//! [`PeerPolicy::ByGid`] adds the second: the peer's group id, read from the socket
//! itself with [`peer_cred`] (`SO_PEERCRED`), must be configured with exactly the
//! producers that peer may send as. A peer whose credentials cannot be read, or whose
//! group is not configured, is refused before any worker thread starts: enforcement
//! fails closed. [`PeerPolicy::AllowAll`] is the unconfigured default (socket file
//! mode only), so existing callers and tests keep working unchanged.

use journal::record::Producer;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;

/// The credentials of the process on the other end of a Unix socket, as the kernel
/// reports them (`SO_PEERCRED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    /// The peer process id (0 if the peer is in a different pid namespace).
    pub pid: i32,
    /// The peer's effective user id at connect time.
    pub uid: u32,
    /// The peer's effective group id at connect time: the identity the policy keys on.
    pub gid: u32,
}

/// Read `stream`'s peer credentials.
///
/// On Linux this is one `getsockopt(SOL_SOCKET, SO_PEERCRED)` call into a
/// `libc::ucred`; both a non-zero return and a short read are errors. On every other
/// platform it is [`io::ErrorKind::Unsupported`], so a [`PeerPolicy::ByGid`] server
/// refuses every peer there rather than serving unauthenticated.
pub fn peer_cred(stream: &UnixStream) -> io::Result<PeerCred> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `cred` is a valid, zeroed `ucred`; `len` starts at its size and the
        // kernel writes at most that much. This is the ONLY `unsafe` in this crate
        // (see the crate manifest's lint comment).
        #[allow(unsafe_code)]
        unsafe {
            let mut cred: libc::ucred = std::mem::zeroed();
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            );
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            if len as usize != std::mem::size_of::<libc::ucred>() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "short SO_PEERCRED reply",
                ));
            }
            Ok(PeerCred {
                pid: cred.pid,
                uid: cred.uid,
                gid: cred.gid,
            })
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = stream;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_PEERCRED is only supported on Linux",
        ))
    }
}

/// Whether the socket checks who is on the other end, and what they may send.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PeerPolicy {
    /// No peer check: the socket file's mode is the sole gate. The default, so
    /// existing callers and tests work unchanged.
    #[default]
    AllowAll,
    /// Fail closed: only the listed group ids may connect, and each group may send
    /// only as its mapped producers (never `writer`, enforced by
    /// [`PeerPolicy::from_gid_map`]).
    ByGid(BTreeMap<u32, BTreeSet<Producer>>),
}

/// What a peer's group may send, resolved from a [`PeerPolicy`] without handing out
/// the map itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerAccess {
    /// Any producer but `writer` (the writer check is the intake's own).
    AllowAny,
    /// Only as these producers.
    AllowSet(BTreeSet<Producer>),
    /// This group may not connect at all.
    Deny,
}

impl PeerPolicy {
    /// Build a fail-closed policy from a group-to-producers map. Refuses an empty
    /// producer set (a group that may connect but send nothing is a configuration
    /// error, not a policy) and refuses to grant `writer` to anyone: the writer's
    /// own records are made by the writer, never admitted from the socket.
    pub fn from_gid_map(map: BTreeMap<u32, BTreeSet<Producer>>) -> Result<PeerPolicy, String> {
        for (gid, producers) in &map {
            if producers.is_empty() {
                return Err(format!("group {gid} has an empty producer set"));
            }
            if producers.contains(&Producer::Writer) {
                return Err("producer writer cannot be granted to a socket peer".into());
            }
        }
        Ok(PeerPolicy::ByGid(map))
    }

    /// What a peer with group id `gid` may send.
    pub fn allowed_for(&self, gid: u32) -> PeerAccess {
        match self {
            PeerPolicy::AllowAll => PeerAccess::AllowAny,
            PeerPolicy::ByGid(map) => match map.get(&gid) {
                Some(set) => PeerAccess::AllowSet(set.clone()),
                None => PeerAccess::Deny,
            },
        }
    }

    /// The number of configured groups (0 under [`PeerPolicy::AllowAll`]).
    pub fn groups(&self) -> usize {
        match self {
            PeerPolicy::AllowAll => 0,
            PeerPolicy::ByGid(map) => map.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn set(producers: &[Producer]) -> BTreeSet<Producer> {
        producers.iter().copied().collect()
    }

    /// This process's effective (uid, gid) from `/proc/self/status` (the second
    /// value on each line): no libc call, so the test stays in safe code.
    fn own_ids() -> (u32, u32) {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let nth = |key: &str| -> u32 {
            let line = status
                .lines()
                .find(|l| l.starts_with(key))
                .unwrap_or_else(|| panic!("no {key} line in /proc/self/status"));
            line[key.len()..]
                .split_whitespace()
                .nth(1)
                .unwrap_or_else(|| panic!("no effective id in {line:?}"))
                .parse()
                .unwrap()
        };
        (nth("Uid:"), nth("Gid:"))
    }

    #[test]
    fn peer_cred_names_this_process() {
        let (a, b) = UnixStream::pair().unwrap();
        let cred = peer_cred(&a).unwrap();
        assert_eq!(cred.pid, std::process::id() as i32);
        let (uid, gid) = own_ids();
        assert_eq!(cred.uid, uid);
        assert_eq!(cred.gid, gid);
        let cred_b = peer_cred(&b).unwrap();
        assert_eq!(cred_b, cred);
    }

    #[test]
    fn from_gid_map_refuses_writer_and_empty_sets() {
        let err = PeerPolicy::from_gid_map(BTreeMap::from([(100, set(&[Producer::Writer]))]))
            .unwrap_err();
        assert_eq!(err, "producer writer cannot be granted to a socket peer");
        let err = PeerPolicy::from_gid_map(BTreeMap::from([(
            100,
            set(&[Producer::R, Producer::Writer]),
        )]))
        .unwrap_err();
        assert_eq!(err, "producer writer cannot be granted to a socket peer");
        let err = PeerPolicy::from_gid_map(BTreeMap::from([(100, BTreeSet::new())])).unwrap_err();
        assert!(err.contains("empty"), "{err}");
        let ok = PeerPolicy::from_gid_map(BTreeMap::from([(100, set(&[Producer::R]))])).unwrap();
        assert_eq!(ok.groups(), 1);
        assert_eq!(
            ok.allowed_for(100),
            PeerAccess::AllowSet(set(&[Producer::R]))
        );
        assert_eq!(ok.allowed_for(101), PeerAccess::Deny);
        assert_eq!(PeerPolicy::AllowAll.allowed_for(999), PeerAccess::AllowAny);
        assert_eq!(PeerPolicy::AllowAll.groups(), 0);
    }
}
