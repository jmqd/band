//! The daemon, as a library so that tests, a simulator and fuzzers can reach
//! each part of it.

#![deny(
    clippy::disallowed_macros,
    clippy::disallowed_methods,
    clippy::disallowed_types,
    reason = "what touches the world is passed in: see clippy.toml"
)]

pub mod daemon;
pub mod effects;
pub mod home;
mod local;
pub mod machine;
pub mod members;
pub mod sync;
mod time;
