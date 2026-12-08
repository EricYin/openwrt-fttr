use super::{command, command_transport};
use crate::mqtt::session::CommandSession;
use crate::mqtt_identity::{Registry, Selection};
use command_transport::PublicationState;
pub use fttr_api::HlOperation as SelectedResult;
use std::{
    io,
    sync::Mutex,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn enqueue_guarded(
    session: &mut CommandSession,
    registry: &Mutex<Registry>,
    selection: &Selection,
    target: &str,
    topic: &str,
    payload: &[u8],
    now: u64,
    transaction: &command::Transaction,
) -> io::Result<()> {
    let state = registry
        .lock()
        .map_err(|_| io::Error::other("MQTT identity state unavailable"))?;
    let snapshot = state
        .resolve(selection, now)
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    if snapshot.mqtt_mac != target || topic != format!("/fttr/subdev/exec/{target}") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MQTT target changed before publication",
        ));
    }
    // Resolve and nonblocking enqueue are atomic against rebinding. No await
    // occurs with this lock held; a full queue is a terminal local error.
    transaction.enqueue_authorized(session, topic, payload)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn execute(
    selection: &Selection,
    script: &str,
    timeout: Duration,
) -> io::Result<SelectedResult> {
    crate::runtime::block_on(execute_async(selection, script, timeout))
}

const EXTERNAL_MAX_HOLD_SECS: u64 = 10;

fn external_intent_stale(value: &serde_json::Value, serial: &str, now_secs: u64) -> bool {
    if value["expires_at"]
        .as_u64()
        .is_some_and(|expires_at| now_secs >= expires_at)
    {
        return true;
    }
    if value["expires_at"].is_null()
        && value["created_at"]
            .as_u64()
            .is_some_and(|created_at| now_secs >= created_at.saturating_add(EXTERNAL_MAX_HOLD_SECS))
    {
        return true;
    }
    let Some(recorded_gen) = value["binding_generation"].as_str() else {
        return false;
    };
    let Ok(registry) = crate::mqtt_identity::shared().lock() else {
        return false;
    };
    registry
        .snapshots(now_secs)
        .into_iter()
        .find(|s| s.optical_sn.as_deref() == Some(serial) && s.reason == "ready")
        .is_some_and(|live| live.binding_generation != recorded_gen)
}

pub async fn execute_async(
    selection: &Selection,
    script: &str,
    timeout: Duration,
) -> io::Result<SelectedResult> {
    if script.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "command must not be empty",
        ));
    }
    let target = crate::mqtt_identity::shared()
        .lock()
        .map_err(|_| io::Error::other("MQTT identity state unavailable"))?
        .resolve(selection, now())
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))?;
    let transaction = command::Transaction::acquire(&target.mqtt_mac)?;
    // Opaque external scripts have no idempotent replay contract. Persist only
    // identity and bounded intent metadata; never persist the script or its secrets.
    let path = crate::provisioning::runtime_store::Record::External.path(&selection.optical_sn);
    let created_at = now();
    let expires_at = created_at.saturating_add(timeout.as_secs().clamp(1, EXTERNAL_MAX_HOLD_SECS));
    let intent = serde_json::json!({"schema_version":1,"pending":true,
        "binding_generation":selection.binding_generation,"onu_id":selection.onu_id,
        "created_at":created_at,"expires_at":expires_at});
    let save = |value: &serde_json::Value| -> io::Result<()> {
        crate::provisioning::storage::write_atomic(
            &path,
            &serde_json::to_vec(value).map_err(io::Error::other)?,
            true,
        )
    };
    save(&intent)?;
    let outcome = execute_request_async(
        &transaction,
        selection,
        command::request_id(),
        script,
        timeout,
    )
    .await;
    finish_external(&path, outcome)
}

fn finish_external(
    path: &str,
    outcome: Result<(SelectedResult, PublicationState), (io::Error, PublicationState)>,
) -> io::Result<SelectedResult> {
    // A correlated terminal reply settles dispatch even if the script failed.
    // After enqueue, loss of the reply does not prove the script stopped.
    let settled = match &outcome {
        Ok((reply, _)) => {
            reply.binding_current
                && reply.result.status == command::CommandStatus::Executed
                && reply.result.exit_code.is_some()
        }
        Err((_, publication)) => *publication == PublicationState::NotEnqueued,
    };
    if settled {
        crate::provisioning::storage::remove_registry(path).map_err(io::Error::other)?;
    }
    outcome.map(|(reply, _)| reply).map_err(|(error, _)| error)
}

pub(super) fn ensure_no_pending(serial: &str) -> io::Result<()> {
    let external = crate::provisioning::runtime_store::Record::External.path(serial);
    match crate::provisioning::storage::read(&external) {
        Ok(bytes) => {
            let value: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if value["pending"].as_bool() != Some(false) {
                if external_intent_stale(&value, serial, now()) {
                    eprintln!(
                        "[!] Clearing expired external command intent (stale generation or timeout)"
                    );
                    let _ = crate::provisioning::storage::remove_registry(&external);
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "unresolved command intent; transaction-aware recovery required",
                    ));
                }
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }

    let native = super::provisioning::ownership_path(serial);
    match crate::provisioning::storage::read(native) {
        Ok(bytes) => {
            let value: serde_json::Value =
                serde_json::from_slice(&bytes).map_err(io::Error::other)?;
            if value["pending"].as_bool() != Some(false) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "unresolved command intent; transaction-aware recovery required",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    Ok(())
}

pub(super) async fn execute_transaction_async(
    transaction: &command::Transaction,
    selection: &Selection,
    script: &str,
    timeout: Duration,
) -> io::Result<SelectedResult> {
    execute_at_async(
        "127.0.0.1:1883".parse().unwrap(),
        crate::mqtt_identity::shared(),
        selection,
        command::request_id(),
        script,
        timeout,
        now,
        Some(transaction),
    )
    .await
    .map(|(result, _)| result)
    .map_err(|failure| failure.error)
}

pub(super) async fn execute_request_async(
    transaction: &command::Transaction,
    selection: &Selection,
    request_id: String,
    script: &str,
    timeout: Duration,
) -> Result<(SelectedResult, PublicationState), (io::Error, PublicationState)> {
    execute_at_async(
        "127.0.0.1:1883".parse().unwrap(),
        crate::mqtt_identity::shared(),
        selection,
        request_id,
        script,
        timeout,
        now,
        Some(transaction),
    )
    .await
    .map_err(|failure| (failure.error, failure.publication))
}

#[cfg(test)]
fn execute_at(
    address: std::net::SocketAddr,
    registry: &Mutex<Registry>,
    selection: &Selection,
    script: &str,
    timeout: Duration,
    clock: impl Fn() -> u64,
) -> io::Result<SelectedResult> {
    crate::runtime::block_on(execute_at_async(
        address,
        registry,
        selection,
        command::request_id(),
        script,
        timeout,
        clock,
        None,
    ))
    .map(|(result, _)| result)
    .map_err(|failure| failure.error)
}

async fn execute_at_async(
    address: std::net::SocketAddr,
    registry: &Mutex<Registry>,
    selection: &Selection,
    request_id: String,
    script: &str,
    timeout: Duration,
    clock: impl Fn() -> u64,
    transaction: Option<&command::Transaction>,
) -> Result<(SelectedResult, PublicationState), command_transport::TransportError> {
    let not_enqueued = |error| command_transport::TransportError {
        error,
        publication: PublicationState::NotEnqueued,
    };
    let target = registry
        .lock()
        .map_err(|_| not_enqueued(io::Error::other("MQTT identity state unavailable")))?
        .resolve(selection, clock())
        .map_err(|message| not_enqueued(io::Error::new(io::ErrorKind::InvalidInput, message)))?;
    let owned_transaction;
    let transaction = match transaction {
        Some(transaction) => transaction,
        None => {
            owned_transaction =
                command::Transaction::acquire(&target.mqtt_mac).map_err(not_enqueued)?;
            &owned_transaction
        }
    };
    if transaction.target() != target.mqtt_mac || !transaction.matches_selection(selection) {
        return Err(not_enqueued(io::Error::new(
            io::ErrorKind::InvalidInput,
            "transaction target changed",
        )));
    }
    let _target_lock = command::lock_target(&target.mqtt_mac).map_err(not_enqueued)?;
    let (result, publication) = command_transport::run_tracked(
        address,
        command_transport::Request {
            target: target.mqtt_mac.clone(),
            script,
            id: request_id,
            timeout,
        },
        |session, topic, payload| {
            enqueue_guarded(
                session,
                registry,
                selection,
                &target.mqtt_mac,
                topic,
                payload,
                clock(),
                transaction,
            )
        },
    )
    .await?;
    let binding_current = registry
        .lock()
        .map_err(|_| command_transport::TransportError {
            error: io::Error::other("MQTT identity state unavailable"),
            publication,
        })?
        .resolve(selection, clock())
        .is_ok();
    Ok((
        SelectedResult {
            target,
            result,
            binding_current,
        },
        publication,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mqtt::test_peer::{self, read, write};
    use rumqttc::{Packet, QoS, SubAck, SubscribeReasonCode};
    use std::{collections::BTreeMap, io::Read, sync::Arc};

    #[test]
    fn external_and_native_pending_or_corrupt_intents_block_every_transaction() {
        let serial = "TEST00000017";
        let native = super::super::provisioning::ownership_path(serial);
        assert!(native.ends_with("/TEST00000017.json"));
        for path in [
            crate::provisioning::runtime_store::Record::External.path(serial),
            native,
        ] {
            for bytes in [b"{\"pending\":true}".as_slice(), b"{", b"{}"] {
                crate::provisioning::storage::write_atomic(&path, bytes, true).unwrap();
                assert!(ensure_no_pending(serial).is_err());
            }
            crate::provisioning::storage::write_atomic(&path, b"{\"pending\":false}", true)
                .unwrap();
            ensure_no_pending(serial).unwrap();
        }
    }

    #[test]
    fn expired_or_stale_generation_external_intent_auto_clears() {
        use crate::provisioning::{runtime_store::Record, storage};

        let serial = "TEST00000019";
        let path = Record::External.path(serial);
        let expired = serde_json::json!({
            "schema_version": 1,
            "pending": true,
            "binding_generation": "old-gen",
            "created_at": 10,
            "expires_at": 20,
        });
        storage::write_atomic(&path, &serde_json::to_vec(&expired).unwrap(), true).unwrap();
        ensure_no_pending(serial).unwrap();
        assert!(storage::read(&path).is_err());

        let legacy = serde_json::json!({
            "schema_version": 1,
            "pending": true,
            "binding_generation": "old-gen",
            "created_at": 10,
        });
        assert!(external_intent_stale(&legacy, serial, 20));
        assert!(!external_intent_stale(&legacy, serial, 15));

        let future = serde_json::json!({
            "schema_version": 1,
            "pending": true,
            "binding_generation": "old-gen",
            "created_at": now(),
            "expires_at": now().saturating_add(600),
        });
        storage::write_atomic(&path, &serde_json::to_vec(&future).unwrap(), true).unwrap();
        assert!(ensure_no_pending(serial).is_err());
        let _ = storage::remove_registry(&path);
    }

    #[test]
    fn external_intent_settles_only_on_current_terminal_reply_or_no_enqueue() {
        use crate::provisioning::{runtime_store::Record, storage};
        use command::CommandStatus;

        let serial = "TEST00000018";
        let path = Record::External.path(serial);
        let reply = |status, exit_code, binding_current| SelectedResult {
            target: fttr_api::MqttSource {
                mqtt_mac: "020000000018".into(),
                optical_sn: Some(serial.into()),
                onu_id: Some(8),
                binding_generation: "fixture".into(),
                last_seen: 100,
                reason: "ready".into(),
            },
            result: command::CommandResult {
                target: "020000000018".into(),
                status,
                request_id: Some("fixture".into()),
                exit_code,
                output: None,
                output_truncated: false,
                error: None,
            },
            binding_current,
        };

        for (status, code, current, settled) in [
            (CommandStatus::Executed, Some(0), true, true),
            (CommandStatus::Executed, Some(7), true, true),
            (CommandStatus::Executed, Some(7), false, false),
            (CommandStatus::Executed, None, true, false),
            (CommandStatus::Timeout, None, true, false),
        ] {
            storage::write_atomic(&path, b"{\"pending\":true}", true).unwrap();
            let result = finish_external(
                &path,
                Ok((
                    reply(status, code, current),
                    PublicationState::FlushConfirmed,
                )),
            )
            .unwrap();
            assert_eq!(result.result.status, status);
            assert_eq!(result.result.exit_code, code);
            assert_eq!(ensure_no_pending(serial).is_ok(), settled);
        }

        for (publication, settled) in [
            (PublicationState::Enqueued, false),
            (PublicationState::FlushConfirmed, false),
            (PublicationState::NotEnqueued, true),
        ] {
            storage::write_atomic(&path, b"{\"pending\":true}", true).unwrap();
            let error = io::Error::new(io::ErrorKind::ConnectionReset, "fixture transport error");
            assert_eq!(
                finish_external(&path, Err((error, publication)))
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::ConnectionReset
            );
            assert_eq!(ensure_no_pending(serial).is_ok(), settled);
        }
    }

    #[test]
    fn command_binding_reply_reports_rebound_without_retargeting() {
        let registry = Arc::new(Mutex::new(Registry::new("daemon-b".into())));
        {
            let mut state = registry.lock().unwrap();
            state.observe("02AABBCCDDEF", 100);
            state.update_topology(
                BTreeMap::from([(3, "H3CT12345679".into())]),
                Ok(BTreeMap::from([(
                    "02AABBCCDDEF".into(),
                    "H3CT12345679".into(),
                )])),
                100,
            );
        }
        let selection = Selection {
            optical_sn: "H3CT12345679".into(),
            onu_id: 3,
            binding_generation: registry.lock().unwrap().snapshots(100)[0]
                .binding_generation
                .clone(),
        };
        let transaction = command::Transaction::acquire("02AABBCCDDEF").unwrap();
        let blocked = execute_at(
            "127.0.0.1:1".parse().unwrap(),
            &registry,
            &selection,
            "fixture",
            Duration::from_secs(1),
            || 100,
        )
        .unwrap_err();
        assert_eq!(blocked.kind(), io::ErrorKind::WouldBlock);
        drop(transaction);
        let peer_registry = registry.clone();
        let (address, worker) = test_peer::spawn(move |mut stream| {
            let Packet::Subscribe(subscription) = read(&mut stream).unwrap() else {
                panic!("expected subscription")
            };
            write(
                &mut stream,
                Packet::SubAck(SubAck::new(
                    subscription.pkid,
                    vec![SubscribeReasonCode::Success(QoS::AtMostOnce)],
                )),
                false,
            );
            let Packet::Publish(published) = read(&mut stream).unwrap() else {
                panic!("expected publication")
            };
            assert_eq!(published.topic, "/fttr/subdev/exec/02AABBCCDDEF");
            let script = std::str::from_utf8(&published.payload).unwrap();
            let id = script
                .split("__FTTR_BEGIN_")
                .nth(1)
                .unwrap()
                .split("__")
                .next()
                .unwrap();
            peer_registry.lock().unwrap().update_topology(
                BTreeMap::new(),
                Ok(BTreeMap::new()),
                100,
            );
            write(
                &mut stream,
                Packet::Publish(rumqttc::Publish::new(
                    format!("{}/resp", published.topic),
                    QoS::AtMostOnce,
                    format!("__FTTR_BEGIN_{id}__\nfixture\n__FTTR_END_{id}__=7\n"),
                )),
                false,
            );
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
        });
        let result = execute_at(
            address,
            &registry,
            &selection,
            "fixture",
            Duration::from_secs(1),
            || 100,
        )
        .unwrap();
        assert_eq!(result.target.mqtt_mac, "02AABBCCDDEF");
        assert_eq!(result.result.exit_code, Some(7));
        assert!(!result.binding_current);
        worker.join().unwrap();
    }

    #[test]
    fn mqtt_identity_changed_after_subscribe_prevents_any_publication() {
        let registry = Arc::new(Mutex::new(Registry::new("daemon-a".into())));
        {
            let mut state = registry.lock().unwrap();
            state.observe("02AABBCCDDEE", 100);
            state.update_topology(
                BTreeMap::from([(2, "H3CT12345678".into())]),
                Ok(BTreeMap::from([(
                    "02AABBCCDDEE".into(),
                    "H3CT12345678".into(),
                )])),
                100,
            );
        }
        let selection = Selection {
            optical_sn: "H3CT12345678".into(),
            onu_id: 2,
            binding_generation: registry.lock().unwrap().snapshots(100)[0]
                .binding_generation
                .clone(),
        };
        let peer_registry = registry.clone();
        let (address, worker) = test_peer::spawn(move |mut stream| {
            let Packet::Subscribe(subscription) = read(&mut stream).unwrap() else {
                panic!("expected subscription")
            };
            peer_registry.lock().unwrap().update_topology(
                BTreeMap::from([(2, "H3CT87654321".into())]),
                Ok(BTreeMap::new()),
                100,
            );
            write(
                &mut stream,
                Packet::SubAck(SubAck::new(
                    subscription.pkid,
                    vec![SubscribeReasonCode::Success(QoS::AtMostOnce)],
                )),
                true,
            );
            assert_eq!(stream.read(&mut [0]).unwrap(), 0); // No command publication.
        });
        let result = execute_at(
            address,
            &registry,
            &selection,
            "fixture",
            Duration::from_secs(1),
            || 100,
        );
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput);
        worker.join().unwrap();
    }
}
