use super::*;

fn fixture(captured: Value) -> PollingConflictFixture {
    let (trace, _records) = sync_channel(1);
    PollingConflictFixture {
        script: Mutex::new(Script::default()),
        snapshot: Mutex::new(Some(captured)),
        trace,
        traced: AtomicUsize::new(0),
    }
}

fn reply(state: &str, blockers: Value) -> Value {
    json!({
        "job_id": "job_00000000000000000000000000000001", "state": state,
        "snapshot_revision": 10, "blockers": blockers, "storage_status": "verified",
        "phase": "queued",
    })
}

fn changed_fields(left: &Value, right: &Value) -> Vec<String> {
    let (left, right) = (left.as_object().unwrap(), right.as_object().unwrap());
    let mut keys: Vec<_> = left
        .keys()
        .chain(right.keys())
        .filter(|key| left.get(*key) != right.get(*key))
        .cloned()
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

const JOB: &str = "job_00000000000000000000000000000001";

#[test]
fn queued_conflict_changes_only_blockers_and_storage_status() {
    for blockers in [json!([]), json!(["hardware_unknown"])] {
        let captured = reply("queued", blockers);
        let replay = fixture(captured.clone())
            .replay(JOB, Action::QueuedBlockerStorageConflict)
            .unwrap();
        assert_eq!(
            changed_fields(&captured, &replay),
            ["blockers", "storage_status"]
        );
        assert_eq!(replay["storage_status"], "storage_integrity_fault");
    }
}

#[test]
fn nonqueued_conflict_changes_only_blockers() {
    let captured = reply("running", json!([]));
    let replay = fixture(captured.clone())
        .replay(JOB, Action::NonqueuedBlockerConflict)
        .unwrap();
    assert_eq!(changed_fields(&captured, &replay), ["blockers"]);
}

#[test]
fn conflicts_are_refused_for_the_wrong_state_or_job() {
    let queued = fixture(reply("queued", json!([])));
    assert!(
        queued
            .replay(JOB, Action::NonqueuedBlockerConflict)
            .is_none()
    );
    let running = fixture(reply("running", json!([])));
    assert!(
        running
            .replay(JOB, Action::QueuedBlockerStorageConflict)
            .is_none()
    );
    let other = "job_00000000000000000000000000000002";
    assert!(queued.replay(other, Action::Duplicate).is_none());
    let duplicate = queued.replay(JOB, Action::Duplicate).unwrap();
    assert_eq!(duplicate, reply("queued", json!([])));
}

#[test]
fn the_script_accepts_only_its_own_actions() {
    let script: Script = decode_json(
        br#"{"job_show":["capture","queued_blocker_storage_conflict","duplicate","nonqueued_blocker_conflict"]}"#,
    )
    .unwrap();
    assert_eq!(script.job_show.len(), 4);
    assert!(decode_json::<Script>(br#"{"job_show":["conflict"]}"#).is_err());
    assert!(decode_json::<Script>(br#"{"info":["pass"]}"#).is_err());
}
