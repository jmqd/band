use std::{collections::BTreeMap, fs, net::SocketAddr, path::Path};

use anyhow::{Context, Result, ensure};
use iroh::EndpointId;

/// Every host in the band, and where each one listens.
pub struct Members(BTreeMap<EndpointId, SocketAddr>);

impl Members {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        let mut members = BTreeMap::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = || format!("{}:{}", path.display(), index + 1);
            let (id, address) = line
                .split_once(char::is_whitespace)
                .with_context(|| format!("{}: expected `<host ID> <IP:port>`", at()))?;
            let id: EndpointId = id
                .parse()
                .with_context(|| format!("{}: bad host ID", at()))?;
            let address = address
                .trim()
                .parse()
                .with_context(|| format!("{}: bad address", at()))?;
            ensure!(
                members.insert(id, address).is_none(),
                "{}: {id} is listed twice",
                at()
            );
        }
        Ok(Self(members))
    }

    pub fn address(&self, id: &EndpointId) -> Option<SocketAddr> {
        self.0.get(id).copied()
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = (EndpointId, SocketAddr)> {
        self.0.iter().map(|(id, address)| (*id, *address))
    }
}
