use super::*;
use std::io::BufRead;

pub(super) const DEVICE: &str = "ABCDEF:test:durability";
const NS: &str = "urn:dslforum-org:cwmp-1-0";

#[test]
fn runtime_tasks_stay_in_memory() {
    let mut server = tests::listener_test_server();
    let path = format!(
        "{}acs-test-memory.json",
        crate::provisioning::runtime_store::PREFIX
    );
    Arc::get_mut(&mut server).unwrap().state_file = path.clone();
    let mut state = server.state.lock().unwrap();
    state.tasks.insert(1, record(1));
    server.save(&state).unwrap();
    assert_eq!(state.tasks.len(), 1);
    assert!(crate::provisioning::storage::read(&path).is_err());
}

fn record(id: u64) -> Task {
    Task {
        id,
        device: DEVICE.into(),
        method: "SetParameterValues".into(),
        args: json!({"parameters":[{"name":"InternetGatewayDevice.LANDevice.1.Test","value":"value"}]}),
        state: TaskState::Queued,
        created: now(),
        sent: None,
        result: None,
    }
}

pub(super) struct Fixture(pub(super) Arc<Server>);

impl Fixture {
    pub(super) fn new() -> Self {
        let mut server = tests::listener_test_server();
        Arc::get_mut(&mut server).unwrap().enabled = true;
        {
            let mut state = server.state.lock().unwrap();
            state.devices.insert(
                DEVICE.into(),
                Device {
                    tree_revision: 0,
                    serial: "durability".into(),
                    oui: "ABCDEF".into(),
                    product_class: "test".into(),
                    peer: "127.0.0.1".into(),
                    namespace: NS.into(),
                    last_inform: now(),
                    endpoint_id: String::new(),
                    inform: json!({}),
                },
            );
            state
                .sessions
                .insert("cookie".into(), (DEVICE.into(), "127.0.0.1".into(), now()));
            server.save(&state).unwrap();
        }
        Self(server)
    }

    pub(super) fn fail_save(&self) {
        fs::create_dir(format!("{}.tmp", self.0.state_file)).unwrap();
    }

    pub(super) fn repair_save(&self) {
        fs::remove_dir(format!("{}.tmp", self.0.state_file)).unwrap();
    }

    pub(super) fn queue(&self) -> Value {
        let task = record(0);
        self.0.execute_small(
            json!({"op":"queue","device":DEVICE,"method":task.method,"args":task.args}),
        )
    }

    pub(super) fn exchange(&self, body: &str) -> (String, String) {
        self.exchange_session(body, "cookie")
    }

    pub(super) fn exchange_session(&self, body: &str, cookie: &str) -> (String, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let server = self.0.clone();
        let registry_scope = crate::provisioning::storage::test_io::registry_scope();
        let worker = std::thread::spawn(move || {
            let _scope =
                crate::provisioning::storage::test_io::enter_registry_scope(&registry_scope);
            let (stream, _) = listener.accept().unwrap();
            serve(&server, stream).unwrap();
        });
        write!(client, "POST /cwmp HTTP/1.1\r\nHost: localhost\r\nCookie: fttr_session={cookie}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        client.flush().unwrap();
        let mut reader = BufReader::new(client);
        let mut headers = String::new();
        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            headers.push_str(&line);
            if line == "\r\n" {
                break;
            }
        }
        let length: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .unwrap_or_else(|| {
                assert!(headers.starts_with("HTTP/1.1 204"));
                "0"
            })
            .parse()
            .unwrap();
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes).unwrap();
        worker.join().unwrap();
        (headers, String::from_utf8(bytes).unwrap())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_file(&self.0.state_file).unwrap();
    }
}

#[test]
fn long_cwmp_session_keeps_rpc_responses_on_same_connection() {
    let fixture = Fixture::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let server = fixture.0.clone();
    let registry_scope = crate::provisioning::storage::test_io::registry_scope();
    let worker = std::thread::spawn(move || {
        let _scope = crate::provisioning::storage::test_io::enter_registry_scope(&registry_scope);
        let (stream, _) = listener.accept().unwrap();
        serve(&server, stream).unwrap();
    });
    let mut reader = BufReader::new(client.try_clone().unwrap());
    let mut body = String::new();
    for _ in 0..70 {
        let queued = fixture.0.execute_small(json!({"op":"queue", "device":DEVICE,
            "method":"GetParameterValues", "args":{"names":["InternetGatewayDevice.DeviceInfo.ModelName"]}}));
        assert!(queued["id"].is_u64(), "{queued}");
        write!(client, "POST /cwmp HTTP/1.1\r\nHost: localhost\r\nCookie: fttr_session=cookie\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        client.flush().unwrap();
        let mut headers = String::new();
        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            headers.push_str(&line);
            if line == "\r\n" {
                break;
            }
        }
        assert!(headers.starts_with("HTTP/1.1 200"), "{headers}");
        assert!(
            !headers.to_ascii_lowercase().contains("connection: close"),
            "{headers}"
        );
        let length: usize = headers
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let mut bytes = vec![0; length];
        reader.read_exact(&mut bytes).unwrap();
        let rpc = soap::parse(std::str::from_utf8(&bytes).unwrap()).unwrap();
        body = soap::envelope(
            NS,
            &rpc.id,
            "<cwmp:GetParameterValuesResponse><ParameterList/></cwmp:GetParameterValuesResponse>",
        );
    }
    drop(reader);
    drop(client);
    worker.join().unwrap();
}

#[test]
fn unresolved_writes_are_not_evicted_under_history_pressure() {
    let fixture = Fixture::new();
    let mut state = fixture.0.state.lock().unwrap();
    for id in 1..=256 {
        let mut task = record(id);
        task.state = if id % 2 == 0 {
            TaskState::Unknown
        } else {
            TaskState::AcceptedPendingApply
        };
        task.sent = Some(now());
        task.release_request();
        state.tasks.insert(id, task);
    }
    state.next_id = 256;

    let reply = fixture.0.enqueue(&mut state, record(257));

    assert_eq!(reply["code"], "backpressure");
    assert_eq!(state.tasks.len(), 256);
    assert!(state.tasks.values().all(Task::unresolved_write));
}

#[test]
fn clean_and_dispatch_preserve_unresolved_write_while_reads_progress() {
    let fixture = Fixture::new();
    {
        let mut state = fixture.0.state.lock().unwrap();
        let mut unresolved = record(1);
        unresolved.state = TaskState::AcceptedPendingApply;
        unresolved.sent = Some(now());
        unresolved.release_request();
        state.tasks.insert(1, unresolved);
        state.tasks.insert(2, record(2));
        let mut read = record(3);
        read.method = "GetParameterValues".into();
        read.args = json!({"names":["InternetGatewayDevice.DeviceInfo.ModelName"]});
        state.tasks.insert(3, read);
    }
    let cleaned: Value = serde_json::from_str(&fixture.0.execute(json!({"op":"clean"}))).unwrap();
    assert_eq!(cleaned["tasks"], 3);

    let mut state = fixture.0.state.lock().unwrap();
    assert!(state.next(DEVICE, NS).unwrap().is_none());
    assert_eq!(state.tasks[&2].state, TaskState::Fault);
    let read = state.next(DEVICE, NS).unwrap().expect("read can proceed");
    assert!(read.xml.contains("<cwmp:GetParameterValues>"));
    assert!(state.tasks[&1].unresolved_write());
}

#[test]
fn queue_rejects_failed_save_without_losing_history_or_consuming_id() {
    let fixture = Fixture::new();
    {
        let mut state = fixture.0.state.lock().unwrap();
        for id in 1..=256 {
            let mut task = record(id);
            task.state = TaskState::Completed;
            task.result = Some(error_result("retained history"));
            state.tasks.insert(id, task);
        }
        state.next_id = 256;
        fixture.0.save(&state).unwrap();
    }
    let before = fs::read(&fixture.0.state_file).unwrap();
    fixture.fail_save();

    let reply = fixture.queue();

    assert!(reply["error"].is_string(), "{reply}");
    let state = fixture.0.state.lock().unwrap();
    assert_eq!(serde_json::to_vec(&*state).unwrap(), before);
    assert_eq!(fs::read(&fixture.0.state_file).unwrap(), before);
    drop(state);
    fixture.repair_save();
    assert_eq!(fixture.queue()["id"], 257);
}

#[test]
fn reset_rejects_failed_save_without_losing_tasks_results_or_sessions() {
    let fixture = Fixture::new();
    assert_eq!(fixture.queue()["id"], 1);
    {
        let mut state = fixture.0.state.lock().unwrap();
        let task = state.tasks.get_mut(&1).unwrap();
        task.state = TaskState::Completed;
        task.result = Some(error_result("retained result"));
        fixture.0.save(&state).unwrap();
    }
    let before = fs::read(&fixture.0.state_file).unwrap();
    fixture.fail_save();

    let reply = fixture
        .0
        .execute_small(json!({"op":"reset_device_tasks","device":DEVICE}));

    assert!(reply["error"].is_string());
    let state = fixture.0.state.lock().unwrap();
    assert_eq!(serde_json::to_vec(&*state).unwrap(), before);
    assert!(state.sessions.contains_key("cookie"));
    assert_eq!(fs::read(&fixture.0.state_file).unwrap(), before);
    drop(state);
    fixture.repair_save();
    assert_eq!(
        fixture
            .0
            .execute_small(json!({"op":"reset_device_tasks","device":DEVICE}))["reset"],
        true
    );
    let state = fixture.0.state.lock().unwrap();
    assert!(state.tasks.is_empty());
    assert!(!state.sessions.contains_key("cookie"));
    assert!(State::load(&fixture.0.state_file).unwrap().tasks.is_empty());
}

#[test]
fn dispatch_sends_no_soap_when_sent_save_fails_and_can_retry_after_repair() {
    let fixture = Fixture::new();
    assert_eq!(fixture.queue()["id"], 1);
    fixture.fail_save();

    let (headers, body) = fixture.exchange("");

    assert!(headers.starts_with("HTTP/1.1 503"), "{headers}");
    assert!(body.is_empty());
    let state = fixture.0.state.lock().unwrap();
    assert_eq!(state.tasks[&1].state, TaskState::Queued);
    assert_eq!(state.tasks[&1].sent, None);
    assert!(state.intents.is_empty());
    drop(state);
    assert_eq!(
        State::load(&fixture.0.state_file).unwrap().tasks[&1].state,
        TaskState::Queued
    );
    fixture.repair_save();
    let (headers, body) = fixture.exchange("");
    assert!(headers.starts_with("HTTP/1.1 200"));
    assert_eq!(soap::parse(&body).unwrap().id, "fttr-1");
    let state = fixture.0.state.lock().unwrap();
    let intent = state
        .intents
        .get(&1)
        .expect("sent write has original intent");
    assert!(intent.matches_method("SetParameterValues"));
    assert!(body.contains(&format!(
        "<ParameterKey>{}</ParameterKey>",
        intent.parameter_key
    )));
    let checkpoint = super::persistence::restart_state(&state);
    assert_eq!(checkpoint.intents.get(&1), Some(intent));
    assert!(!serde_json::to_string(&checkpoint)
        .unwrap()
        .contains("\"value\""));
}

#[test]
fn response_plus_next_save_failure_never_requeues_the_already_emitted_write() {
    let fixture = Fixture::new();
    assert_eq!(fixture.queue()["id"], 1);
    assert_eq!(fixture.queue()["id"], 2);
    let (_, first) = fixture.exchange("");
    assert_eq!(soap::parse(&first).unwrap().id, "fttr-1");
    fixture.fail_save();
    let response = soap::envelope(
        NS,
        "fttr-1",
        "<cwmp:SetParameterValuesResponse><Status>0</Status></cwmp:SetParameterValuesResponse>",
    );

    let (headers, body) = fixture.exchange(&response);

    assert!(headers.starts_with("HTTP/1.1 503"));
    assert!(body.is_empty());
    let state = fixture.0.state.lock().unwrap();
    assert_eq!(state.tasks[&1].state, TaskState::Unknown);
    assert_eq!(state.tasks[&2].state, TaskState::Queued);
    assert!(state.intents.contains_key(&1));
    drop(state);
    let mut restarted = State::load(&fixture.0.state_file).unwrap();
    assert_eq!(restarted.tasks[&1].state, TaskState::Unknown);
    assert!(restarted.next(DEVICE, NS).unwrap().is_none());
    assert_eq!(restarted.tasks[&2].state, TaskState::Fault);
    fixture.repair_save();
    let (_, next) = fixture.exchange("");
    assert!(!next.contains("SetParameterValues"));
}

const RECOVERY_NAME: &str = "InternetGatewayDevice.LANDevice.1.Test";
const RECOVERY_KEY: &str = "InternetGatewayDevice.ManagementServer.ParameterKey";
const RECOVERY_VALUE: &str = "test-write-recovery-value";

fn send_set(fixture: &Fixture, value: &str, acknowledge: bool) -> String {
    assert_eq!(fixture.0.execute_small(json!({"op":"queue","device":DEVICE,"method":"SetParameterValues","args":{"parameters":[{"name":RECOVERY_NAME,"value":value}]}}))["id"], 1);
    assert_eq!(
        soap::parse(&fixture.exchange("").1).unwrap().method,
        "SetParameterValues"
    );
    if acknowledge {
        let response = soap::envelope(
            NS,
            "fttr-1",
            "<cwmp:SetParameterValuesResponse><Status>1</Status></cwmp:SetParameterValuesResponse>",
        );
        assert!(fixture.exchange(&response).0.starts_with("HTTP/1.1 204"));
    }
    fixture.0.state.lock().unwrap().intents[&1]
        .parameter_key
        .clone()
}

fn recovery_probe(fixture: &Fixture, inform_key: &str) -> (String, String) {
    let inform = soap::envelope(NS, "fixture-inform", &format!("<cwmp:Inform><DeviceId><OUI>ABCDEF</OUI><ProductClass>test</ProductClass><SerialNumber>durability</SerialNumber></DeviceId><ParameterList><ParameterValueStruct><Name>{RECOVERY_KEY}</Name><Value xsi:type=\"xsd:string\">{inform_key}</Value></ParameterValueStruct></ParameterList></cwmp:Inform>"));
    let (headers, _) = fixture.exchange(&inform);
    let cookie = headers
        .lines()
        .find_map(|line| line.strip_prefix("Set-Cookie: fttr_session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let read = soap::parse(&fixture.exchange_session("", &cookie).1).unwrap();
    assert_eq!(read.method, "GetParameterValues");
    (cookie, read.id)
}

fn recovery_values(id: &str, key: &str, value: &str, attribute: &str) -> String {
    soap::envelope(NS, id, &format!("<cwmp:GetParameterValuesResponse xmlns:t=\"http://www.w3.org/2001/XMLSchema\"><ParameterList><ParameterValueStruct><Name>{RECOVERY_KEY}</Name><Value xsi:type=\"t:string\">{key}</Value></ParameterValueStruct><ParameterValueStruct><Name>{RECOVERY_NAME}</Name><Value xsi:type=\"t:string\"{attribute}>{value}</Value></ParameterValueStruct></ParameterList></cwmp:GetParameterValuesResponse>"))
}

#[test]
fn qualified_deferred_set_settles_after_restart_and_checkpoint_retry() {
    let fixture = Fixture::new();
    let key = send_set(&fixture, RECOVERY_VALUE, true);
    assert!(fixture.queue()["error"].is_string());
    {
        let mut state = fixture.0.state.lock().unwrap();
        assert_eq!(state.tasks[&1].state, TaskState::AcceptedPendingApply);
        let bytes = serde_json::to_vec(&super::persistence::restart_state(&state)).unwrap();
        assert!(!String::from_utf8_lossy(&bytes).contains(RECOVERY_VALUE));
        *state = State::restore_checkpoint(&bytes).unwrap();
        assert_eq!(state.tasks[&1].state, TaskState::Unknown);
        assert!(state.intents[&1]
            .deferred
            .as_ref()
            .unwrap()
            .source_peer
            .is_some());
    }
    let (cookie, id) = recovery_probe(&fixture, &key);
    let readback = recovery_values(&id, &key, RECOVERY_VALUE, "");
    let old_checkpoint = fs::read(&fixture.0.state_file).unwrap();
    fixture.fail_save();
    assert!(fixture
        .exchange_session(&readback, &cookie)
        .0
        .starts_with("HTTP/1.1 503"));
    assert_eq!(fs::read(&fixture.0.state_file).unwrap(), old_checkpoint);
    assert!(fixture.queue()["error"].is_string());
    {
        let mut state = fixture.0.state.lock().unwrap();
        assert!(state.tasks[&1].unresolved_write());
        assert_eq!(state.tasks.len(), 1);
        assert!(state.intents.contains_key(&1));
        super::recovery::retry_now(&mut state, 1);
    }
    fixture.repair_save();
    let (cookie, id) = recovery_probe(&fixture, &key);
    let readback = recovery_values(&id, &key, RECOVERY_VALUE, "");
    assert!(fixture
        .exchange_session(&readback, &cookie)
        .0
        .starts_with("HTTP/1.1 204"));
    {
        let state = fixture.0.state.lock().unwrap();
        assert_eq!(state.tasks[&1].state, TaskState::Completed);
        assert!(state.intents.is_empty());
        assert!(super::persistence::restart_state(&state).tasks.is_empty());
        assert_eq!(state.tasks.len(), 1);
    }
    assert_eq!(
        fixture.0.execute_small(json!({"op":"task","id":1}))["result"]["recovery"],
        "verified_deferred_set"
    );
    assert!(!fs::read_to_string(&fixture.0.state_file)
        .unwrap()
        .contains(RECOVERY_VALUE));
    assert!(fixture.queue()["id"].is_number());
}

#[test]
fn recovery_never_settles_an_unacknowledged_or_ambiguous_write() {
    for (ack, inform_matches, original, read_value, attribute, expected) in [
        (
            false,
            true,
            RECOVERY_VALUE,
            RECOVERY_VALUE,
            "",
            json!({"observed":"matching"}),
        ),
        (
            true,
            false,
            RECOVERY_VALUE,
            RECOVERY_VALUE,
            "",
            json!("uncorrelated"),
        ),
        (
            true,
            true,
            RECOVERY_VALUE,
            "old-value",
            "",
            json!({"observed":"different"}),
        ),
        (
            true,
            true,
            RECOVERY_VALUE,
            RECOVERY_VALUE,
            " xsi:nil=\"true\"",
            json!({"observed":"incomplete"}),
        ),
        (
            true,
            true,
            "******",
            "******",
            "",
            json!({"observed":"matching_unverifiable"}),
        ),
    ] {
        let fixture = Fixture::new();
        let key = send_set(&fixture, original, ack);
        let (cookie, id) = recovery_probe(&fixture, if inform_matches { &key } else { "earlier" });
        let readback = recovery_values(&id, &key, read_value, attribute);
        assert!(fixture
            .exchange_session(&readback, &cookie)
            .0
            .starts_with("HTTP/1.1 204"));
        let status = fixture.0.execute_small(json!({"op":"devices"}));
        assert_eq!(status["write_observations"]["1"]["evidence"], expected);
        assert!(fixture.queue()["error"].is_string());
        let state = fixture.0.state.lock().unwrap();
        assert!(state.tasks[&1].unresolved_write());
        assert_eq!(state.tasks.len(), 1);
        assert!(!fs::read_to_string(&fixture.0.state_file)
            .unwrap()
            .contains(original));
    }
}

#[test]
fn deferred_add_instance_survives_process_restart_as_unresolved() {
    let fixture = Fixture::new();
    let object = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice.";
    let busy = || {
        fixture.0.execute_command(
            crate::cwmp::transport::Command::Busy {
                device: DEVICE.into(),
            },
            true,
        )
    };
    assert_eq!(busy()["tree_revision"], 0);
    assert_eq!(fixture.0.execute_small(json!({"op":"queue","device":DEVICE,"method":"GetParameterNames","args":{"path":object,"next_level":false}}))["id"], 1);
    assert_eq!(
        soap::parse(&fixture.exchange("").1).unwrap().method,
        "GetParameterNames"
    );
    let names = soap::envelope(
        NS,
        "fttr-1",
        "<cwmp:GetParameterNamesResponse><ParameterList/></cwmp:GetParameterNamesResponse>",
    );
    assert!(fixture.exchange(&names).0.starts_with("HTTP/1.1 204"));
    assert_eq!(
        fixture.0.state.lock().unwrap().results[&1].tree_revision,
        Some(0)
    );
    assert_eq!(
        fixture.0.execute_small(
            json!({"op":"queue","device":DEVICE,"method":"AddObject","args":{"object":object}})
        )["id"],
        2
    );
    assert_eq!(
        soap::parse(&fixture.exchange("").1).unwrap().method,
        "AddObject"
    );
    let response = soap::envelope(NS, "fttr-2", "<cwmp:AddObjectResponse><InstanceNumber>17</InstanceNumber><Status>1</Status></cwmp:AddObjectResponse>");
    assert!(fixture.exchange(&response).0.starts_with("HTTP/1.1 204"));
    assert!(busy()["tree_revision"].is_null());
    let state = fixture.0.state.lock().unwrap();
    assert_eq!(state.devices[DEVICE].tree_revision, 1);
    assert_eq!(state.results[&1].tree_revision, Some(0));
    let bytes = serde_json::to_vec(&super::persistence::restart_state(&state)).unwrap();
    let restored = State::restore_checkpoint(&bytes).unwrap();
    assert_eq!(restored.tasks[&2].state, TaskState::Unknown);
    assert_eq!(
        restored.intents[&2]
            .deferred
            .as_ref()
            .unwrap()
            .instance
            .unwrap()
            .get(),
        17
    );
}

fn open_followup(fixture: &Fixture) -> String {
    use crate::cwmp::transport::Command;
    assert_eq!(
        fixture.0.execute_command(
            Command::queue(
                DEVICE,
                "GetParameterValues",
                json!({"names":["InternetGatewayDevice.DeviceInfo.ModelName"]})
            ),
            true
        )["id"],
        1
    );
    let request = soap::parse(&fixture.exchange("").1).unwrap();
    assert_eq!(request.id, "fttr-1");
    soap::envelope(NS, &request.id, "<cwmp:GetParameterValuesResponse><ParameterList><ParameterValueStruct><Name>InternetGatewayDevice.DeviceInfo.ModelName</Name><Value xsi:type=\"xsd:string\">test</Value></ParameterValueStruct></ParameterList></cwmp:GetParameterValuesResponse>")
}

#[test]
fn provisioning_can_enqueue_a_committed_followup_on_the_same_cwmp_session() {
    let fixture = Fixture::new();
    let response = open_followup(&fixture);
    std::thread::scope(|scope| {
        let exchange = scope.spawn(|| fixture.exchange(&response));
        let (headers, body) = {
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                let mut state = fixture.0.state.lock().unwrap();
                if state.followups.contains_key(DEVICE) && state.dispatch.parsing.is_empty() {
                    assert!(state.ack_result(1));
                    assert_eq!(
                        fixture.0.enqueue_owned(&mut state, record(2), true)["id"],
                        2
                    );
                    break;
                }
                drop(state);
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
            exchange.join().unwrap()
        };

        assert!(headers.starts_with("HTTP/1.1 200"));
        let next = soap::parse(&body).unwrap();
        assert_eq!(next.method, "SetParameterValues");
        assert_eq!(next.id, "fttr-2");
        let saved = State::load(&fixture.0.state_file).unwrap();
        assert_eq!(saved.tasks[&1].state, TaskState::Completed);
        assert_eq!(saved.tasks[&2].state, TaskState::Unknown);
        assert!(body.contains(&saved.intents[&2].parameter_key));
    });
}

#[test]
fn operation_completion_wakes_only_its_own_parked_response() {
    use std::sync::mpsc;

    let fixture = Fixture::new();
    let response = open_followup(&fixture);
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        let fixture = &fixture;
        scope.spawn(move || tx.send(fixture.exchange(&response)).unwrap());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let mut state = fixture.0.state.lock().unwrap();
            if state.followups.contains_key(DEVICE) {
                assert!(!state.finish_followup(DEVICE, 2));
                assert!(!state.finish_followup("other-cpe", 1));
                assert!(state.ack_result(1));
                assert!(state.finish_followup(DEVICE, 1));
                break;
            }
            drop(state);
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        let (headers, body) = rx.recv_timeout(Duration::from_millis(450)).unwrap();
        assert!(headers.starts_with("HTTP/1.1 204"));
        assert!(body.is_empty());
        let state = fixture.0.state.lock().unwrap();
        assert!(!state.finish_followup(DEVICE, 1));
        assert!(!state.live_sessions.contains_key(DEVICE));
    });
}

#[test]
fn queued_followup_can_reuse_session_when_capacity_frees_up() {
    use std::sync::mpsc;

    let fixture = Fixture::new();
    let response = open_followup(&fixture);
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        let fixture = &fixture;
        scope.spawn(move || tx.send(fixture.exchange(&response)).unwrap());
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let held = loop {
            let mut state = fixture.0.state.lock().unwrap();
            if state.followups.contains_key(DEVICE) && state.dispatch.parsing.is_empty() {
                assert!(state.ack_result(1));
                let held = state
                    .budget
                    .reserve(
                        super::resources::RESULT_BYTES,
                        super::resources::RESULT_BYTES,
                    )
                    .unwrap();
                assert_eq!(
                    fixture.0.enqueue_owned(&mut state, record(2), true)["id"],
                    2
                );
                assert!(state.finish_followup(DEVICE, 1));
                break held;
            }
            drop(state);
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        };
        assert!(matches!(
            rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        drop(held);
        let (headers, body) = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(headers.starts_with("HTTP/1.1 200"));
        let next = soap::parse(&body).unwrap();
        assert_eq!(next.method, "SetParameterValues");
        assert_eq!(next.id, "fttr-2");
        let saved = State::load(&fixture.0.state_file).unwrap();
        assert!(body.contains(&saved.intents[&2].parameter_key));
    });
}

#[test]
fn idle_followup_ends_session_without_leasing_rpc_capacity() {
    let fixture = Fixture::new();
    let response = open_followup(&fixture);
    let (headers, body) = fixture.exchange(&response);
    assert!(headers.starts_with("HTTP/1.1 204"));
    assert!(body.is_empty());
    let state = fixture.0.state.lock().unwrap();
    assert!(state.followups.is_empty());
    assert!(!state.live_sessions.contains_key(DEVICE));
    assert_eq!(state.resources_view()["dispatch_bytes"], 0);
    assert_eq!(state.tasks[&1].state, TaskState::Completed);
}
