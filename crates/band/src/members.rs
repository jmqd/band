use std::{collections::BTreeMap, fs, net::SocketAddr, path::Path, str::FromStr};

use anyhow::{Context, Error, Result, bail, ensure};
use band_core::identity::HostId;
use iroh::EndpointId;

use crate::sync::MAX_MEMBERS;

#[derive(Clone, Copy)]
pub struct Member {
    /// Names the host, and proves which records it wrote.
    pub id: HostId,
    /// Proves who is at the other end of a connection.
    pub endpoint_id: EndpointId,
    pub address: SocketAddr,
}

/// Every host in the band, by host ID.
pub struct Members(BTreeMap<HostId, Member>);

/// Reads a line of the members file.
impl FromStr for Member {
    type Err = Error;

    fn from_str(line: &str) -> Result<Self> {
        let fields: Vec<_> = line.split_whitespace().collect();

        let &[id, endpoint_id, address] = fields.as_slice() else {
            bail!("expected `<host ID> <endpoint ID> <IP:port>`; `band keygen` prints both IDs");
        };

        Ok(Self {
            id: id.parse()?,
            endpoint_id: endpoint_id.parse().context("bad endpoint ID")?,
            address: address.parse().context("bad address")?,
        })
    }
}

impl Members {
    pub fn new(members: impl IntoIterator<Item = Member>) -> Result<Self> {
        let mut band = Self(BTreeMap::new());

        for member in members {
            band.add(member)?;
        }

        Ok(band)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        let mut band = Self(BTreeMap::new());

        for (index, line) in text.lines().enumerate() {
            let line = line.trim();

            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            line.parse()
                .and_then(|member| band.add(member))
                .with_context(|| format!("{}:{}", path.display(), index + 1))?;
        }

        Ok(band)
    }

    fn add(&mut self, member: Member) -> Result<()> {
        let Member {
            id, endpoint_id, ..
        } = member;
        ensure!(
            self.0.len() < MAX_MEMBERS,
            "over {MAX_MEMBERS} members, the most that can sync"
        );
        ensure!(
            self.by_endpoint_id(&endpoint_id).is_none(),
            "endpoint {endpoint_id} is listed twice"
        );
        ensure!(
            self.0.insert(id, member).is_none(),
            "host {id} is listed twice"
        );

        Ok(())
    }

    pub fn get(&self, id: &HostId) -> Option<&Member> {
        self.0.get(id)
    }

    pub fn by_endpoint_id(&self, id: &EndpointId) -> Option<&Member> {
        self.iter().find(|member| member.endpoint_id == *id)
    }

    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Member> {
        self.0.values()
    }
}
