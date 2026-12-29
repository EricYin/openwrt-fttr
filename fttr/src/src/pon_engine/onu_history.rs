use super::{GponOnu, OnuState};
use fttr_api::{OnuIdentity, OnuOpticalLoss, RecentOfflineOnu};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const OFFLINE_TTL: Duration = Duration::from_secs(120);
const OFFLINE_CAPACITY: usize = 128;
const ALARM_MAX_AGE: Duration = Duration::from_secs(2);

#[derive(Default)]
pub(super) struct OnuHistory {
    offline: BTreeMap<String, (Instant, RecentOfflineOnu)>,
    // Indexed by slot for the current registration only. Clear at withdrawal
    // or replacement, even if the next registration uses the same serial.
    pending: BTreeMap<u8, PendingLoss>,
}

#[derive(Default)]
struct PendingLoss {
    losi_at: Option<Instant>,
    lofi_at: Option<Instant>,
}

impl OnuHistory {
    pub(super) fn remember_offline(
        &mut self,
        now: Instant,
        onu: &GponOnu,
        identity: Option<&OnuIdentity>,
    ) {
        self.clear_loss(onu.onu_id);
        if onu.state != OnuState::O5Operation {
            return;
        }
        self.offline
            .retain(|_, (at, _)| now.saturating_duration_since(*at) < OFFLINE_TTL);
        let serial = onu.full_sn_str();
        let prior = self.offline.get(&serial).map(|(_, row)| row);
        let model = identity
            .and_then(|value| value.equipment_id.clone())
            .or_else(|| prior.map(|row| row.model.clone()))
            .unwrap_or_else(|| onu.model.clone());
        let firmware_version = identity
            .filter(|value| !value.software_images.is_empty())
            .map(|value| value.software_images.join("; "))
            .or_else(|| prior.map(|row| row.firmware_version.clone()))
            .unwrap_or_else(|| onu.firmware_version.clone());
        self.offline.insert(
            serial.clone(),
            (
                now,
                RecentOfflineOnu {
                    serial_number: serial,
                    last_onu_id: onu.onu_id,
                    vendor: onu.vendor_str(),
                    model,
                    firmware_version,
                    offline_seconds: 0,
                },
            ),
        );
        if self.offline.len() > OFFLINE_CAPACITY {
            if let Some((serial, _)) = self.offline.iter().min_by_key(|(_, (at, _))| *at) {
                let serial = serial.clone();
                self.offline.remove(&serial);
            }
        }
    }

    pub(super) fn recent_offline(&self, now: Instant, onus: &[GponOnu]) -> Vec<RecentOfflineOnu> {
        if self.offline.is_empty() {
            return Vec::new();
        }
        let live: BTreeSet<_> = onus
            .iter()
            .filter(|onu| onu.state == OnuState::O5Operation)
            .map(GponOnu::full_sn_str)
            .collect();
        let mut rows: Vec<_> = self
            .offline
            .values()
            .filter_map(|(at, row)| {
                let age = now.saturating_duration_since(*at);
                (age < OFFLINE_TTL && !live.contains(&row.serial_number)).then(|| {
                    (
                        Reverse(*at),
                        RecentOfflineOnu {
                            offline_seconds: age.as_secs() as u32,
                            ..row.clone()
                        },
                    )
                })
            })
            .collect();
        rows.sort_by_key(|(at, _)| *at);
        rows.into_iter().map(|(_, row)| row).collect()
    }

    #[cfg(any(feature = "platform-fiberhome-an4475-g2", test))]
    pub(super) fn observe_loss(&mut self, now: Instant, id: u8, loss: OnuOpticalLoss) {
        let pending = self.pending.entry(id).or_default();
        if loss.losi {
            pending.losi_at = Some(now);
        }
        if loss.lofi {
            pending.lofi_at = Some(now);
        }
    }

    pub(super) fn pending_loss(&self, now: Instant, id: u8) -> Option<OnuOpticalLoss> {
        let pending = self.pending.get(&id)?;
        let fresh = |at| now.saturating_duration_since(at) <= ALARM_MAX_AGE;
        let loss = OnuOpticalLoss {
            losi: pending.losi_at.is_some_and(fresh),
            lofi: pending.lofi_at.is_some_and(fresh),
        };
        (loss.losi || loss.lofi).then_some(loss)
    }

    pub(super) fn clear_loss(&mut self, id: u8) {
        self.pending.remove(&id);
    }
}
