use super::*;
use crate::controller::topology::{self, Snapshot};
use crate::controller::ubus_mib::UBUS_ERROR_INTERNAL;
use std::sync::Arc;

impl Handlers {
    fn topology_snapshot(&self, id: Option<&str>) -> Result<Option<Arc<Snapshot>>, i32> {
        if let Some(id) = id {
            if id.is_empty() || id.len() > 96 {
                return Err(2);
            }
            return Ok(self
                .topology
                .lock()
                .map_err(|_| UBUS_ERROR_INTERNAL)?
                .get(id));
        }
        // get_status releases all engine/device locks before querying external services.
        let status = self.get_status(EmptyRequest {})?;
        #[allow(unused_mut)] // Modified only when the K155 adapter is compiled in.
        let mut snapshot = topology::build(status, &self.engine, &self.services);
        // Reject mixed registrations if optical identity changed during local collection.
        {
            let engine = self.engine.lock().map_err(|_| UBUS_ERROR_INTERNAL)?;
            let services = self.services.lock().map_err(|_| UBUS_ERROR_INTERNAL)?;
            let observed: Vec<_> = snapshot
                .reply
                .nodes
                .iter()
                .filter_map(|node| match &node.detail {
                    TopologyNodeDetail::Onu(onu) if onu.onu_id.is_some() => Some(onu),
                    _ => None,
                })
                .collect();
            if observed.len() != engine.active_onus.len() {
                return Err(UBUS_ERROR_INTERNAL);
            }
            for onu in observed {
                let id = onu.onu_id.unwrap();
                if !engine.active_onus.iter().any(|current| {
                    let sn = current.full_sn_str().trim().to_ascii_uppercase();
                    current.onu_id == id
                        && Some(current.state) == onu.registration
                        && onu.serial_number.as_deref() == (!sn.is_empty()).then_some(sn.as_str())
                }) {
                    return Err(UBUS_ERROR_INTERNAL);
                }
                if let Some(business) = &onu.business {
                    if services.get(&id).map(|s| s.generation).unwrap_or_default()
                        != business.generation
                    {
                        return Err(UBUS_ERROR_INTERNAL);
                    }
                }
            }
            // Attach private samples only while the same registration and service
            // generation validated above are locked. Snapshot pagination then keeps
            // the extension consistent with the rest of this topology snapshot.
            #[cfg(feature = "device-hwtc")]
            for node in &mut snapshot.reply.nodes {
                let TopologyNodeDetail::Onu(onu) = &mut node.detail else {
                    continue;
                };
                let (Some(id), Some(sn), Some(business)) = (
                    onu.onu_id,
                    onu.serial_number.as_deref(),
                    onu.business.as_ref(),
                ) else {
                    continue;
                };
                if onu.registration != Some(RegistrationState::O5Operation) || !onu.identity_current
                {
                    continue;
                }
                let Some(state) = services.get(&id).filter(|state| {
                    state.generation == business.generation
                        && state.phase != crate::model::BusinessPhase::Offline
                }) else {
                    continue;
                };
                let (Some(active), Some(identity)) = (
                    engine.active_onus.iter().find(|current| {
                        current.onu_id == id
                            && current.full_sn_str().trim().eq_ignore_ascii_case(sn)
                            && current.state == crate::pon_engine::ploam::OnuState::O5Operation
                    }),
                    state.identity.as_ref(),
                ) else {
                    continue;
                };
                let vendor = String::from_utf8_lossy(&active.vendor_id);
                if crate::devices::select_with_serial(&vendor, identity, Some(sn))
                    == crate::devices::Adapter::Hwtc(crate::devices::hwtc::Profile::K155)
                {
                    onu.extensions.k155 = Some(
                        state
                            .private_info
                            .as_ref()
                            .map(|info| info.snapshot(std::time::Instant::now()))
                            .unwrap_or_default(),
                    );
                }
            }
        }
        Ok(Some(
            self.topology
                .lock()
                .map_err(|_| UBUS_ERROR_INTERNAL)?
                .insert(snapshot),
        ))
    }

    pub(super) fn get_topology(&self, _: EmptyRequest) -> Result<TopologyReply, i32> {
        Ok(self
            .topology_snapshot(None)?
            .ok_or(UBUS_ERROR_INTERNAL)?
            .reply
            .clone())
    }

    pub(super) fn get_topology_node(
        &self,
        request: TopologyNodeRequest,
    ) -> Result<TopologyNodeReply, i32> {
        validate_node(&request.node_id)?;
        Ok(
            match self.topology_snapshot(request.snapshot_id.as_deref())? {
                Some(snapshot) => snapshot.node(&request.node_id),
                None => TopologyNodeReply::Error {
                    code: TopologyQueryError::SnapshotExpired,
                },
            },
        )
    }

    /// Compact MAC hints for one ONU, sourced only from the topology snapshot.
    /// No SN suffix / hostname guessing: every MAC comes from an observed
    /// bridge-learning or wireless-association entry under the matched node.
    pub(super) fn get_device_mac_hints(
        &self,
        request: DeviceMacHintsRequest,
    ) -> Result<DeviceMacHintsReply, i32> {
        let target_sn = request
            .optical_sn
            .as_deref()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());
        // Without a concrete ONU there is no meaningful scope; never dump every
        // MAC learned behind every node.
        let Some(target_sn) = target_sn else {
            return Ok(DeviceMacHintsReply { macs: Vec::new() });
        };

        let snapshot = match self.topology_snapshot(None)? {
            Some(snapshot) => snapshot,
            None => return Ok(DeviceMacHintsReply { macs: Vec::new() }),
        };

        let mut macs = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for node in &snapshot.reply.nodes {
            let TopologyNodeDetail::Onu(onu) = &node.detail else {
                continue;
            };
            let Some(sn) = onu.serial_number.as_deref() else {
                continue;
            };
            if sn.to_ascii_uppercase() != target_sn {
                continue;
            }
            let clients = snapshot.clients(&TopologyClientsRequest {
                node_id: node.id.clone(),
                snapshot_id: Some(snapshot.reply.snapshot_id.clone()),
                cursor: None,
                limit: Some(256),
            });
            if let TopologyClientsReply::Ok {
                clients: client_list,
                ..
            } = clients
            {
                for client in client_list {
                    let mac = client.mac.to_ascii_lowercase();
                    if mac.is_empty() || !seen.insert(mac.clone()) {
                        continue;
                    }
                    macs.push(DeviceMacHint {
                        mac,
                        hostname: client.hostname,
                        relation: client.relation,
                        source: client.source,
                    });
                }
            }
        }

        Ok(DeviceMacHintsReply { macs })
    }

    pub(super) fn get_topology_clients(
        &self,
        request: TopologyClientsRequest,
    ) -> Result<TopologyClientsReply, i32> {
        validate_node(&request.node_id)?;
        if request.limit.is_some_and(|limit| limit == 0 || limit > 256)
            || request.cursor.as_ref().is_some_and(|s| s.len() > 32)
        {
            return Err(2);
        }
        if request.cursor.is_some() && request.snapshot_id.is_none() {
            return Ok(TopologyClientsReply::Error {
                code: TopologyQueryError::InvalidCursor,
            });
        }
        Ok(
            match self.topology_snapshot(request.snapshot_id.as_deref())? {
                Some(snapshot) => snapshot.clients(&request),
                None => TopologyClientsReply::Error {
                    code: TopologyQueryError::SnapshotExpired,
                },
            },
        )
    }
}

fn validate_node(id: &str) -> Result<(), i32> {
    if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
        Err(2)
    } else {
        Ok(())
    }
}
