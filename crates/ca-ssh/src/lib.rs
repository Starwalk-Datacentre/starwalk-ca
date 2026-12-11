//! The built-in SSH client. Exec channels only, pinned host keys, bounded
//! replies: there is no code path that requests forwarding, an agent or a pty.
//!
//! - [`known_hosts`]: the managed known_hosts (pins), shared with 1.2.x.
//! - [`client`]: connections, commands, scp uploads and key scans.
//! - [`conn`]: what `ca` holds: a connection (or, in test builds, a fake).

pub mod client;
pub mod conn;
pub mod keygen;
pub mod known_hosts;
