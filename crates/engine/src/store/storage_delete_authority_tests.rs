use super::*;

#[test]
fn a_live_store_handle_keeps_authority_after_the_actor_exits() {
    let (_dir, root_path, store) = open_store();
    let root = OwnedRoot::open(&root_path, RootPurpose::EngineData).unwrap();
    store.sender.send(Command::Close).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    while !store.actor_finished() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(store.actor_finished());
    assert!(AuthorityLease::acquire(&root).is_err());
    drop(store);
    assert!(AuthorityLease::acquire(&root).is_ok());
}
