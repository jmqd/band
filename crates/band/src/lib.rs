//! The daemon, as a library so that tests, a simulator and fuzzers can reach
//! each part of it.

pub mod daemon;
pub mod home;
mod local;
pub mod machine;
pub mod members;
pub mod platform;
pub mod sync;
