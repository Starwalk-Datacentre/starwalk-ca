//! The built-in SSH client. Exec channels only, pinned host keys, bounded
//! replies: there is no code path that requests forwarding, an agent or a pty.
//!
//! So far: reading the pinned host keys (`known_hosts`).

pub mod known_hosts;
