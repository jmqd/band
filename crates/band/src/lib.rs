//! The part of the daemon that reads bytes from other hosts, as a library so
//! that tests and fuzzers can reach it without a network.

pub mod sync;
