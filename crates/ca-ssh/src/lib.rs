//! The built-in SSH client. Exec channels only, pinned host keys, bounded
//! replies: there is no code path that requests forwarding, an agent or a pty.
//!
//! - [`known_hosts`]: the managed known_hosts (pins), shared with 1.2.x.
//! - [`client`]: connections, commands, scp uploads and key scans.

pub mod client;
pub mod known_hosts;
