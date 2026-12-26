use super::*;
use crate::diagnostics::has_publication_reclaim_failure;
use crate::store::results::tests::{seed_running, store_at};
use crate::store::results::{self, ResultUsage};
use dissect3d_platform::RootPurpose;
use rusqlite::Connection;
use std::cell::{Cell, RefCell};
use std::fs;

#[derive(Clone, Copy, PartialEq, Eq)]
enum StoreFault {
    Claim,
    Confirm,
}

struct Ledger(RefCell<Connection>, Cell<Option<StoreFault>>);

impl ResultLedger for Ledger {
    fn reserve(&self, request: PublicationReservation) -> Result<(), CoreError> {
        results::reserve(&mut self.0.borrow_mut(), &request)
    }

    fn mark_prepared(&self, result_id: &str) -> Result<(), CoreError> {
        results::mark_prepared(&mut self.0.borrow_mut(), result_id)
    }

    fn abandon(&self, result_id: &str) -> Result<(), CoreError> {
        results::abandon(&mut self.0.borrow_mut(), result_id)
    }

    fn claim_reclaim(&self) -> Result<ReclaimBatch, CoreError> {
        self.claim_reclaim_after(None)
    }

    fn claim_reclaim_after(&self, after: Option<ReclaimKey>) -> Result<ReclaimBatch, CoreError> {
        if self.1.get() == Some(StoreFault::Claim) {
            return Err(CoreError::StoreUnavailable);
        }
        results::claim_reclaim_after(&mut self.0.borrow_mut(), after.as_ref())
    }

    fn confirm_reclaimed(&self, objects: Vec<String>) -> Result<u64, CoreError> {
        if self.1.get() == Some(StoreFault::Confirm) {
            self.1.set(None);
            return Err(CoreError::StoreUnavailable);
        }
        results::confirm_reclaimed(&mut self.0.borrow_mut(), &objects)
    }

    fn known_objects(&self, names: Vec<String>) -> Result<Vec<String>, CoreError> {
        results::known_objects(&mut self.0.borrow_mut(), &names)
    }
}

impl Ledger {
    fn new(scratch: &std::path::Path) -> Self {
        Self(
            RefCell::new(store_at(&scratch.join("store.sqlite3"))),
            Cell::new(None),
        )
    }

    fn reserve_files(&self, sequence: u32, artifact_count: u32) -> Vec<String> {
        let job_id = format!("job_{sequence:032x}");
        let attempt_id = format!("att_{sequence:032x}");
        let result_id = format!("res_{sequence:032x}");
        let publication_id = format!("pub_{sequence:032x}");
        seed_running(&self.0.borrow(), &job_id, &attempt_id, i64::from(sequence));
        let file = |object_name, role, filename| ReservedFile {
            object_name,
            role,
            filename,
            media_type: "application/octet-stream".to_owned(),
            byte_length: 1,
            sha256: Sha256::digest(b"x").into(),
        };
        let files: Vec<_> = (0..artifact_count)
            .map(|index| {
                let object_id = sequence * 64 + index;
                file(
                    format!("art_{object_id:032x}"),
                    FileRole::Artifact,
                    format!("mesh-{index}.obj"),
                )
            })
            .chain(std::iter::once(file(
                publication_id.clone(),
                FileRole::Manifest,
                "manifest.json".to_owned(),
            )))
            .collect();
        let names = files.iter().map(|file| file.object_name.clone()).collect();
        self.reserve(PublicationReservation {
            result_id,
            publication_id,
            job_id,
            attempt_id,
            limits_mode: PublicationLimitsMode::PartSet10,
            files,
            available_space_bytes: u64::MAX / 4,
        })
        .unwrap();
        names
    }

    fn abandon_attempt(&self, sequence: u32) {
        self.abandon(&format!("res_{sequence:032x}")).unwrap();
        self.0
            .borrow()
            .execute(
                "UPDATE job_execution SET state='failed' WHERE job_id=?1",
                [format!("job_{sequence:032x}")],
            )
            .unwrap();
    }

    fn usage(&self) -> ResultUsage {
        results::usage(&mut self.0.borrow_mut()).unwrap()
    }
}

#[test]
fn reclamation_passes_a_full_blocked_batch_within_one_allocation() {
    let scratch = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&scratch.path().join("engine"), RootPurpose::EngineData).unwrap();
    let ledger = Ledger::new(scratch.path());
    let first = ledger.reserve_files(1, 64);
    let second = ledger.reserve_files(2, 1);
    let (blocked, first_tail) = first.split_at(64);
    for name in blocked {
        root.ensure_private_directory(&under(OBJECTS_DIR, name).unwrap())
            .unwrap();
    }
    for name in first_tail.iter().chain(&second) {
        root.write_atomic(&under(OBJECTS_DIR, name).unwrap(), b"x")
            .unwrap();
    }
    ledger.abandon_attempt(1);
    ledger.abandon_attempt(2);

    let mut cursor = ReclaimCursor::default();
    assert_eq!(
        reclaim_turn_until(&ledger, &root, &mut cursor, || false),
        Err(PublicationError::Storage),
    );
    assert_eq!(ledger.usage().private_bytes, 67);
    let tail = reclaim_turn_until(&ledger, &root, &mut cursor, || false).unwrap();
    assert_eq!((tail.deleted, tail.released_bytes), (3, 2));
    assert!(!tail.more);
    assert_eq!(ledger.usage().private_bytes, 65);
    assert!(has_publication_reclaim_failure(&root));
    for name in blocked {
        let path = root.path().join(OBJECTS_DIR).join(name);
        assert!(path.is_dir());
        fs::remove_dir(path).unwrap();
    }
    let recovered = reclaim_turn_until(&ledger, &root, &mut cursor, || false).unwrap();
    assert_eq!((recovered.deleted, recovered.released_bytes), (64, 65));
    assert_eq!(ledger.usage(), ResultUsage::default());
    assert!(!has_publication_reclaim_failure(&root));
}

#[test]
fn audit_quarantines_a_distinct_orphan_and_preserves_the_referenced_file() {
    let scratch = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&scratch.path().join("engine"), RootPurpose::EngineData).unwrap();
    let ledger = Ledger::new(scratch.path());
    let files = ledger.reserve_files(1, 1);
    let canonical = under(OBJECTS_DIR, &files[0]).unwrap();
    let alternate = under(OBJECTS_DIR, &files[0].to_ascii_uppercase()).unwrap();
    root.write_atomic(&alternate, b"x").unwrap();
    let distinct_spelling = match root.read_file(&canonical, 1) {
        Ok(bytes) => {
            assert_eq!(bytes, b"x");
            false
        }
        Err(PlatformError::NotFound) => {
            // Use identical contents so only native identity distinguishes the files.
            root.write_atomic(&canonical, b"x").unwrap();
            true
        }
        Err(error) => panic!("alternate lookup failed: {error:?}"),
    };
    root.write_atomic(&under(OBJECTS_DIR, "stray.bin").unwrap(), b"y")
        .unwrap();

    let audited = audit_turn_until(&ledger, &root, &mut AuditCursor::default(), || false).unwrap();
    assert_eq!(audited.quarantined, 1 + usize::from(distinct_spelling));
    assert_eq!(root.read_file(&canonical, 1).unwrap(), b"x");
    if distinct_spelling {
        assert_eq!(root.read_file(&alternate, 1), Err(PlatformError::NotFound));
    }
}

#[test]
fn failed_claim_and_confirmation_record_storage_unavailable_until_a_clean_sweep() {
    for (fault, drain) in [
        (StoreFault::Claim, false),
        (StoreFault::Confirm, false),
        (StoreFault::Confirm, true),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let root =
            OwnedRoot::create_private(&scratch.path().join("engine"), RootPurpose::EngineData)
                .unwrap();
        let ledger = Ledger::new(scratch.path());
        let files = ledger.reserve_files(1, 1);
        for name in &files {
            root.write_atomic(&under(OBJECTS_DIR, name).unwrap(), b"x")
                .unwrap();
        }
        ledger.abandon_attempt(1);
        ledger.1.set(Some(fault));

        // Simulate shutdown arriving while confirmation is in flight.
        let stopping = || drain && ledger.1.get().is_none();
        let mut cursor = ReclaimCursor::default();
        assert_eq!(
            reclaim_turn_until(&ledger, &root, &mut cursor, stopping),
            Err(PublicationError::Storage)
        );
        assert_eq!(ledger.usage().private_bytes, 2);
        let record = root
            .read_file(
                &RelativePath::parse("run/publication-reclaim.json").unwrap(),
                1024,
            )
            .unwrap();
        let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
        assert_eq!(record["code"], "storage_unavailable");

        ledger.1.set(None);
        let recovered = reclaim_turn_until(&ledger, &root, &mut cursor, || false).unwrap();
        assert_eq!(recovered.released_bytes, 2);
        assert_eq!(ledger.usage(), ResultUsage::default());
        reclaim_turn_until(&ledger, &root, &mut cursor, || false).unwrap();
        assert!(!has_publication_reclaim_failure(&root));
    }
}
