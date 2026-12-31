//! The bands that `lab/bands.nix` describes, for the lab and the simulator.

#![allow(dead_code, reason = "the lab and the simulator each use a part")]

use std::{collections::BTreeMap, env, process::Command};

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Description {
    /// How many hosts each region has.
    pub hosts: BTreeMap<String, u16>,
    /// The regions that can reach each other. Each pair is listed once.
    #[serde(default)]
    pub links: BTreeMap<String, BTreeMap<String, Quality>>,
}

/// What a network does to what it carries, each way.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct Quality {
    pub delay_ms: u32,
    /// How much sooner or later than that something may arrive.
    pub jitter_ms: u32,
    pub loss_percent: u8,
}

impl Description {
    /// So many hosts next to each other.
    pub fn of(hosts: u16) -> Self {
        Self {
            hosts: BTreeMap::from([("home".to_owned(), hosts)]),
            links: BTreeMap::new(),
        }
    }
}

/// Asks Nix, unless `BAND_LAB_BANDS` has its answer, as in a container that has
/// no Nix.
pub fn descriptions() -> BTreeMap<String, Description> {
    let bands = env::var("BAND_LAB_BANDS").unwrap_or_else(|_| {
        let nix = Command::new("nix")
            .args(["eval", "--json", "--file"])
            .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../../lab/bands.nix"))
            .output()
            .expect("this needs Nix, or its answer in BAND_LAB_BANDS");
        assert!(nix.status.success(), "{nix:?}");
        String::from_utf8(nix.stdout).expect("JSON is text")
    });

    serde_json::from_str(&bands).expect("lab/bands.nix describes bands")
}

pub fn description(band: &str) -> Description {
    let description = descriptions().remove(band);
    description.unwrap_or_else(|| panic!("lab/bands.nix has no {band}"))
}
