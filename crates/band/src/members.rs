use std::{collections::BTreeMap, fs, net::SocketAddr, path::Path};

use anyhow::{Context, Result, bail, ensure};
use band_core::HostId;
use iroh::EndpointId;

#[derive(Clone, Copy)]
pub struct Member {
    /// Names the host, and proves which records it wrote.
    pub id: HostId,
    /// Proves who is at the other end of a connection.
    pub endpoint: EndpointId,
    pub address: SocketAddr,
}

/// Every host in the band, by host ID.
pub struct Members(BTreeMap<HostId, Member>);

impl Members {
    pub fn load(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        let mut members = Self(BTreeMap::new());

        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            members
                .add(line)
                .with_context(|| format!("{}:{}", path.display(), index + 1))?;
        }

        Ok(members)
    }

    fn add(&mut self, line: &str) -> Result<()> {
        let fields: Vec<_> = line.split_whitespace().collect();

        let &[id, endpoint, address] = fields.as_slice() else {
            bail!("expected `<host ID> <endpoint ID> <IP:port>`");
        };

        let member = Member {
            id: id.parse()?,
            endpoint: endpoint.parse().context("bad endpoint ID")?,
            address: address.parse().context("bad address")?,
        };
        ensure!(
            self.by_endpoint(&member.endpoint).is_none(),
            "endpoint {endpoint} is listed twice"
        );
        ensure!(
            self.0.insert(member.id, member).is_none(),
            "host {id} is listed twice"
        );

        Ok(())
    }

    pub fn get(&self, id: &HostId) -> Option<&Member> {
        self.0.get(id)
    }

    pub fn by_endpoint(&self, endpoint: &EndpointId) -> Option<&Member> {
        self.iter().find(|member| member.endpoint == *endpoint)
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Member> {
        self.0.values()
    }
}

