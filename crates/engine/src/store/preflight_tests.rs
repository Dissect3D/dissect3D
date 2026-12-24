#![expect(
    clippy::disallowed_methods,
    reason = "Preflight tests build real SQLite stores and crash-left WAL images directly; \
              production opens only via store/schema.rs"
)]
//! The read-only pre-open format check against real SQLite files:
//! clean stores, crash-left WAL images copied while a connection still holds
//! committed but uncheckpointed frames, and forged WAL tails. Every case also
//! proves the check left every file in the root byte- and time-identical.
use super::*;
use dissect3d_platform::RootPurpose;
use std::collections::BTreeMap;
use std::time::SystemTime;

const V1_APP: i64 = 0x4433_4442;
const V1: i64 = 1;
const WAL_NAME: &str = "metadata.sqlite3-wal";
const SHM_NAME: &str = "metadata.sqlite3-shm";
const JOURNAL_NAME: &str = "metadata.sqlite3-journal";

struct Fixture {
    parent: tempfile::TempDir,
    root: OwnedRoot,
}

fn fixture() -> Fixture {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("engine"), RootPurpose::EngineData).unwrap();
    Fixture { parent, root }
}

fn rel(name: &str) -> RelativePath {
    RelativePath::parse(name).unwrap()
}

fn native(root: &OwnedRoot, name: &str) -> PathBuf {
    root.path_for_native_vfs(&rel(name))
}

fn exists(root: &OwnedRoot, name: &str) -> bool {
    std::fs::symlink_metadata(native(root, name)).is_ok()
}

type Snapshot = BTreeMap<PathBuf, (bool, u64, Option<SystemTime>, [u8; 32])>;

/// Every entry under `path`: kind, length, modification time and digest.
fn snapshot(path: &Path) -> Snapshot {
    let mut entries = BTreeMap::new();
    let mut pending = vec![path.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let entry = entry.unwrap();
            let metadata = std::fs::symlink_metadata(entry.path()).unwrap();
            let digest: [u8; 32] = if metadata.is_file() {
                Sha256::digest(std::fs::read(entry.path()).unwrap()).into()
            } else {
                [0; 32]
            };
            if metadata.is_dir() {
                pending.push(entry.path());
            }
            entries.insert(
                entry.path(),
                (
                    metadata.is_dir(),
                    metadata.len(),
                    metadata.modified().ok(),
                    digest,
                ),
            );
        }
    }
    entries
}

fn check(root: &OwnedRoot) -> Result<PreflightStatus, CoreError> {
    verify_store_format_within(root, V1_APP, V1, MAX_PREFLIGHT_WAL_BYTES)
}

/// Run the check and prove it changed nothing in the root or its parent.
fn check_unchanged(fixture: &Fixture) -> Result<PreflightStatus, CoreError> {
    let before = snapshot(fixture.parent.path());
    let result = check(&fixture.root);
    assert_eq!(
        snapshot(fixture.parent.path()),
        before,
        "preflight mutated files"
    );
    result
}

fn assert_incompatible(fixture: &Fixture) {
    assert!(
        matches!(check_unchanged(fixture), Err(CoreError::StoreIncompatible)),
        "expected StoreIncompatible"
    );
}

fn assert_platform(fixture: &Fixture) {
    assert!(
        matches!(check_unchanged(fixture), Err(CoreError::Platform(_))),
        "expected a platform refusal"
    );
}

fn open(root: &OwnedRoot) -> Connection {
    if !exists(root, DATABASE_NAME) {
        root.write_atomic(&rel(DATABASE_NAME), &[]).unwrap();
    }
    Connection::open(native(root, DATABASE_NAME)).unwrap()
}

fn wal_mode(connection: &Connection) {
    let mode: String = connection
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

/// A cleanly closed store: SQLite checkpoints and removes its WAL on close.
fn clean_store(root: &OwnedRoot, app: i64, version: i64, wal: bool) {
    let connection = open(root);
    if wal {
        wal_mode(&connection);
    }
    connection
        .execute_batch("CREATE TABLE fixture(value BLOB);")
        .unwrap();
    connection
        .pragma_update(None, "application_id", app)
        .unwrap();
    connection
        .pragma_update(None, "user_version", version)
        .unwrap();
    drop(connection);
    assert!(!exists(root, WAL_NAME));
}

/// Checkpoint everything into the main file, then keep later commits in the
/// WAL only.
fn checkpoint_then_hold(connection: &Connection) {
    connection
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    connection
        .pragma_update(None, "wal_autocheckpoint", 0)
        .unwrap();
}

/// Copy a live store's files into `target` while its connection still holds
/// committed, never-checkpointed frames: the image a crash leaves behind.
fn crash_left(target: &OwnedRoot, build: impl FnOnce(&Connection)) {
    let source = fixture();
    let connection = open(&source.root);
    wal_mode(&connection);
    build(&connection);
    for name in [DATABASE_NAME, WAL_NAME, SHM_NAME] {
        if exists(&source.root, name) {
            let bytes = std::fs::read(native(&source.root, name)).unwrap();
            target.write_atomic(&rel(name), &bytes).unwrap();
        }
    }
    drop(connection);
    assert!(std::fs::metadata(native(target, WAL_NAME)).unwrap().len() > 32);
}

fn main_header(root: &OwnedRoot) -> Vec<u8> {
    std::fs::read(native(root, DATABASE_NAME)).unwrap()[..100].to_vec()
}

#[test]
fn matching_header_without_a_complete_first_page_is_incompatible() {
    let fixture = fixture();
    clean_store(&fixture.root, V1_APP, V1, true);
    let header = main_header(&fixture.root);
    fixture
        .root
        .write_atomic(&rel(DATABASE_NAME), &header)
        .unwrap();

    assert_incompatible(&fixture);
}

#[test]
fn a_clean_store_missing_pages_declared_in_its_header_is_incompatible() {
    let fixture = fixture();
    clean_store(&fixture.root, V1_APP, V1, true);
    let mut bytes = std::fs::read(native(&fixture.root, DATABASE_NAME)).unwrap();
    let header = main_header(&fixture.root);
    let header = <[u8; HEADER_BYTES]>::try_from(header).unwrap();
    let page_size = main_page_size(&header).unwrap();
    assert_eq!(header[24..28], header[92..96]);
    assert!(be_u32(&header[28..32]) > 1);
    bytes.truncate(page_size);
    fixture
        .root
        .write_atomic(&rel(DATABASE_NAME), &bytes)
        .unwrap();

    assert_incompatible(&fixture);
}

#[test]
fn a_wal_beside_a_rollback_mode_main_cannot_change_its_identity() {
    let fixture = fixture();
    committed_v1_over_main_v0(&fixture.root);
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::Compatible));
    let mut bytes = std::fs::read(native(&fixture.root, DATABASE_NAME)).unwrap();
    bytes[18..20].copy_from_slice(&[1, 1]);
    fixture
        .root
        .write_atomic(&rel(DATABASE_NAME), &bytes)
        .unwrap();

    assert_incompatible(&fixture);
}

fn header_i32(header: &[u8], offset: usize) -> i32 {
    i32::from_be_bytes(header[offset..offset + 4].try_into().unwrap())
}

/// Main file says v1; a committed WAL frame says v2.
fn committed_v2_over_main_v1(root: &OwnedRoot) {
    crash_left(root, |connection| {
        connection
            .execute_batch("CREATE TABLE fixture(value BLOB);")
            .unwrap();
        connection
            .pragma_update(None, "application_id", V1_APP)
            .unwrap();
        connection.pragma_update(None, "user_version", V1).unwrap();
        checkpoint_then_hold(connection);
        connection.pragma_update(None, "user_version", 2).unwrap();
    });
    assert_eq!(header_i32(&main_header(root), 60), 1);
}

/// Main file is an unmarked empty database; committed WAL frames mark it v1.
fn committed_v1_over_main_v0(root: &OwnedRoot) {
    crash_left(root, |connection| {
        connection
            .execute_batch("CREATE TABLE fixture(value BLOB);")
            .unwrap();
        checkpoint_then_hold(connection);
        connection
            .pragma_update(None, "application_id", V1_APP)
            .unwrap();
        connection.pragma_update(None, "user_version", V1).unwrap();
    });
    let header = main_header(root);
    assert_eq!((header_i32(&header, 68), header_i32(&header, 60)), (0, 0));
}

// ---------------------------------------------------------------------------
// WAL fixture surgery (independent of the code under test except the
// checksum, whose correctness the real-SQLite cases establish).

struct Wal {
    bytes: Vec<u8>,
    page_size: usize,
}

impl Wal {
    fn read(root: &OwnedRoot) -> Self {
        let bytes = std::fs::read(native(root, WAL_NAME)).unwrap();
        let page_size = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
        Self { bytes, page_size }
    }

    fn write(&self, root: &OwnedRoot) {
        root.write_atomic(&rel(WAL_NAME), &self.bytes).unwrap();
    }

    fn frame_len(&self) -> usize {
        WAL_FRAME_HEADER_BYTES + self.page_size
    }

    /// `(page number, size after commit)` of every whole frame.
    fn frames(&self) -> Vec<(u32, u32)> {
        self.bytes[WAL_HEADER_BYTES..]
            .chunks_exact(self.frame_len())
            .map(|frame| {
                (
                    u32::from_be_bytes(frame[0..4].try_into().unwrap()),
                    u32::from_be_bytes(frame[4..8].try_into().unwrap()),
                )
            })
            .collect()
    }

    fn big_endian(&self) -> bool {
        self.bytes[3] & 1 == 1
    }

    /// The running checksum after the header and every whole frame.
    fn running_checksum(&self) -> (u32, u32) {
        let mut sum = wal_checksum(self.big_endian(), &self.bytes[..24], (0, 0));
        for frame in self.bytes[WAL_HEADER_BYTES..].chunks_exact(self.frame_len()) {
            sum = wal_checksum(self.big_endian(), &frame[..8], sum);
            sum = wal_checksum(self.big_endian(), &frame[WAL_FRAME_HEADER_BYTES..], sum);
        }
        sum
    }

    /// Append one frame for page 1 carrying `user_version`; with `valid`
    /// false its checksum is wrong, as in a torn write.
    fn append_page1(&mut self, root: &OwnedRoot, commit: u32, user_version: i32, valid: bool) {
        let mut page = std::fs::read(native(root, DATABASE_NAME)).unwrap();
        page.truncate(self.page_size);
        page[60..64].copy_from_slice(&user_version.to_be_bytes());
        page[68..72].copy_from_slice(&(V1_APP as i32).to_be_bytes());
        let mut header = [0_u8; WAL_FRAME_HEADER_BYTES];
        header[0..4].copy_from_slice(&1_u32.to_be_bytes());
        header[4..8].copy_from_slice(&commit.to_be_bytes());
        header[8..16].copy_from_slice(&self.bytes[16..24]);
        let sum = wal_checksum(self.big_endian(), &header[..8], self.running_checksum());
        let (s0, s1) = wal_checksum(self.big_endian(), &page, sum);
        let s0 = if valid { s0 } else { s0 ^ 1 };
        header[16..20].copy_from_slice(&s0.to_be_bytes());
        header[20..24].copy_from_slice(&s1.to_be_bytes());
        self.bytes.extend_from_slice(&header);
        self.bytes.extend_from_slice(&page);
    }

    /// Recompute the header and every frame checksum in the WAL's own byte
    /// order, so only an edited field can make it invalid.
    fn reseal(&mut self) {
        let big_endian = self.big_endian();
        let mut sum = wal_checksum(big_endian, &self.bytes[..24], (0, 0));
        self.bytes[24..28].copy_from_slice(&sum.0.to_be_bytes());
        self.bytes[28..32].copy_from_slice(&sum.1.to_be_bytes());
        let frame_len = self.frame_len();
        for frame in self.bytes[WAL_HEADER_BYTES..].chunks_exact_mut(frame_len) {
            sum = wal_checksum(big_endian, &frame[..8], sum);
            sum = wal_checksum(big_endian, &frame[WAL_FRAME_HEADER_BYTES..], sum);
            frame[16..20].copy_from_slice(&sum.0.to_be_bytes());
            frame[20..24].copy_from_slice(&sum.1.to_be_bytes());
        }
    }

    /// Re-encode a native little-endian WAL with big-endian checksums.
    fn reencode_big_endian(&mut self) {
        assert!(!self.big_endian());
        self.bytes[0..4].copy_from_slice(&0x377f_0683_u32.to_be_bytes());
        self.reseal();
    }
}

// ---------------------------------------------------------------------------
// Fresh roots.

#[test]
fn an_absent_database_is_fresh_and_nothing_is_created() {
    let fixture = fixture();
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::FreshMissing));
    assert!(!exists(&fixture.root, DATABASE_NAME));
}

#[test]
fn an_empty_database_is_fresh() {
    let fixture = fixture();
    fixture.root.write_atomic(&rel(DATABASE_NAME), &[]).unwrap();
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::FreshEmpty));
}

#[test]
fn empty_sidecars_beside_a_fresh_database_are_tolerated() {
    let fixture = fixture();
    for name in [WAL_NAME, SHM_NAME, JOURNAL_NAME] {
        fixture.root.write_atomic(&rel(name), &[]).unwrap();
    }
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::FreshMissing));
    fixture.root.write_atomic(&rel(DATABASE_NAME), &[]).unwrap();
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::FreshEmpty));
}

#[test]
fn a_non_empty_sidecar_without_a_database_is_refused() {
    for (database, sidecar) in [
        (false, WAL_NAME),
        (false, SHM_NAME),
        (false, JOURNAL_NAME),
        (true, WAL_NAME),
        (true, SHM_NAME),
        (true, JOURNAL_NAME),
    ] {
        let fixture = fixture();
        if database {
            fixture.root.write_atomic(&rel(DATABASE_NAME), &[]).unwrap();
        }
        fixture.root.write_atomic(&rel(sidecar), b"orphan").unwrap();
        assert_incompatible(&fixture);
    }
}

// ---------------------------------------------------------------------------
// Clean stores.

#[test]
fn a_clean_consolidated_v1_wal_store_is_compatible() {
    let fixture = fixture();
    clean_store(&fixture.root, V1_APP, V1, true);
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::Compatible));
}

#[test]
fn clean_development_future_foreign_and_unmarked_stores_are_refused() {
    for (app, version) in [
        (0x4433_4431, 10),
        (0x4433_4431, 11),
        (0x4433_4431, 1),
        (V1_APP, 2),
        (V1_APP, 99),
        (V1_APP, 0),
        (V1_APP, -1),
        (0, 0),
        (0x1234_5678, 1),
    ] {
        let fixture = fixture();
        clean_store(&fixture.root, app, version, true);
        assert_incompatible(&fixture);
    }
}

#[test]
fn a_rollback_journal_store_is_refused_even_with_the_v1_markers() {
    let fixture = fixture();
    clean_store(&fixture.root, V1_APP, V1, false);
    assert_eq!(main_header(&fixture.root)[18..20], [1, 1]);
    assert_incompatible(&fixture);
}

#[test]
fn a_hot_rollback_journal_is_refused_beside_a_v1_store() {
    let fixture = fixture();
    clean_store(&fixture.root, V1_APP, V1, true);
    fixture
        .root
        .write_atomic(&rel(JOURNAL_NAME), b"hot journal bytes")
        .unwrap();
    assert_incompatible(&fixture);
}

#[test]
fn truncated_non_sqlite_and_bad_page_size_main_files_are_refused() {
    let mut valid = fixture();
    clean_store(&valid.root, V1_APP, V1, true);
    let original = std::fs::read(native(&valid.root, DATABASE_NAME)).unwrap();
    let mut bad_page_size = original.clone();
    bad_page_size[16..18].copy_from_slice(&1000_u16.to_be_bytes());
    let mut zero_page_size = original.clone();
    zero_page_size[16..18].copy_from_slice(&0_u16.to_be_bytes());
    for bytes in [
        original[..50].to_vec(),
        original[..99].to_vec(),
        vec![0x5a; 4096],
        bad_page_size,
        zero_page_size,
    ] {
        valid = fixture();
        valid
            .root
            .write_atomic(&rel(DATABASE_NAME), &bytes)
            .unwrap();
        assert_incompatible(&valid);
    }
}

#[test]
fn a_65536_byte_page_size_is_read_from_its_encoded_form() {
    let fixture = fixture();
    let connection = open(&fixture.root);
    // The page size takes effect when the first page is written.
    connection.pragma_update(None, "page_size", 65_536).unwrap();
    wal_mode(&connection);
    connection
        .execute_batch("CREATE TABLE fixture(value BLOB);")
        .unwrap();
    connection
        .pragma_update(None, "application_id", V1_APP)
        .unwrap();
    connection.pragma_update(None, "user_version", V1).unwrap();
    drop(connection);
    assert_eq!(main_header(&fixture.root)[16..18], [0, 1]);
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::Compatible));
}

// ---------------------------------------------------------------------------
// Crash-left WAL images.

#[test]
fn a_committed_wal_version_overrides_the_main_header() {
    let fixture = fixture();
    committed_v2_over_main_v1(&fixture.root);
    assert_incompatible(&fixture);
}

#[test]
fn committed_wal_markers_make_an_unmarked_main_file_compatible() {
    let fixture = fixture();
    committed_v1_over_main_v0(&fixture.root);
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::Compatible));
}

#[test]
fn page_one_before_the_commit_frame_of_one_transaction_is_promoted_at_commit() {
    let fixture = fixture();
    crash_left(&fixture.root, |connection| {
        connection
            .execute_batch("CREATE TABLE fixture(value BLOB);")
            .unwrap();
        checkpoint_then_hold(connection);
        connection
            .execute_batch(&format!(
                "BEGIN; PRAGMA application_id={V1_APP}; PRAGMA user_version={V1};
                 INSERT INTO fixture SELECT randomblob(3000) FROM
                    (WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<40)
                     SELECT i FROM n);
                 COMMIT;"
            ))
            .unwrap();
    });
    let frames = Wal::read(&fixture.root).frames();
    let page1 = frames.iter().position(|frame| frame.0 == 1).unwrap();
    let commits = frames
        .iter()
        .enumerate()
        .filter(|(_, frame)| frame.1 > 0)
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    assert_eq!(frames[page1].1, 0, "page 1 is not the commit frame");
    assert_eq!(commits.len(), 1);
    assert!(commits[0] > page1);
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::Compatible));
}

#[test]
fn torn_and_uncommitted_tails_after_a_committed_page_one_are_ignored() {
    // Torn: a commit frame for page 1 whose checksum does not chain.
    let torn = fixture();
    committed_v1_over_main_v0(&torn.root);
    let mut wal = Wal::read(&torn.root);
    wal.append_page1(&torn.root, 2, 2, false);
    wal.write(&torn.root);
    assert_eq!(check_unchanged(&torn), Ok(PreflightStatus::Compatible));

    // Uncommitted: a valid page-1 frame with no commit after it.
    let open_tail = fixture();
    committed_v1_over_main_v0(&open_tail.root);
    let mut wal = Wal::read(&open_tail.root);
    wal.append_page1(&open_tail.root, 0, 2, true);
    wal.write(&open_tail.root);
    assert_eq!(check_unchanged(&open_tail), Ok(PreflightStatus::Compatible));

    // Partial: half a frame left by a crash during the write.
    let partial = fixture();
    committed_v1_over_main_v0(&partial.root);
    let mut wal = Wal::read(&partial.root);
    let whole = wal.bytes.len();
    wal.append_page1(&partial.root, 2, 2, true);
    wal.bytes.truncate(whole + wal.frame_len() / 2);
    wal.write(&partial.root);
    assert_eq!(check_unchanged(&partial), Ok(PreflightStatus::Compatible));

    // Control: the same forged frame, committed and valid, takes effect.
    let committed = fixture();
    committed_v1_over_main_v0(&committed.root);
    let mut wal = Wal::read(&committed.root);
    wal.append_page1(&committed.root, 2, 2, true);
    wal.write(&committed.root);
    assert_incompatible(&committed);
}

#[test]
fn frames_from_an_earlier_wal_generation_are_ignored() {
    // A restarted WAL keeps stale frames beyond its new ones; their salts
    // belong to the previous header and must not be read as committed.
    let fixture = fixture();
    committed_v1_over_main_v0(&fixture.root);
    let mut wal = Wal::read(&fixture.root);
    wal.append_page1(&fixture.root, 2, 2, true);
    let frame_start = wal.bytes.len() - wal.frame_len();
    wal.bytes[frame_start + 8] ^= 0xff;
    wal.write(&fixture.root);
    assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::Compatible));
}

#[test]
fn big_endian_wal_checksums_are_verified() {
    let compatible = fixture();
    committed_v1_over_main_v0(&compatible.root);
    let mut wal = Wal::read(&compatible.root);
    wal.reencode_big_endian();
    wal.write(&compatible.root);
    assert_eq!(
        check_unchanged(&compatible),
        Ok(PreflightStatus::Compatible)
    );

    let refused = fixture();
    committed_v2_over_main_v1(&refused.root);
    let mut wal = Wal::read(&refused.root);
    wal.reencode_big_endian();
    wal.write(&refused.root);
    assert_incompatible(&refused);

    // Little-endian words under the big-endian magic do not chain.
    let mismatched = fixture();
    committed_v1_over_main_v0(&mismatched.root);
    let mut wal = Wal::read(&mismatched.root);
    wal.bytes[0..4].copy_from_slice(&0x377f_0683_u32.to_be_bytes());
    wal.write(&mismatched.root);
    assert_incompatible(&mismatched);
}

#[test]
fn malformed_wal_headers_are_refused() {
    let corruptions: [fn(&mut Wal); 7] = [
        |wal| wal.bytes[0] ^= 0xff,
        // Each field alone, with every checksum valid: removing its check
        // would expose the committed page instead of rejecting the malformed WAL.
        |wal| {
            wal.bytes[7] ^= 0x01;
            wal.reseal();
        },
        |wal| {
            wal.bytes[8..12].copy_from_slice(&1024_u32.to_be_bytes());
            wal.reseal();
        },
        |wal| wal.bytes[7] ^= 0x01,
        |wal| wal.bytes[8..12].copy_from_slice(&1024_u32.to_be_bytes()),
        |wal| wal.bytes[25] ^= 0x01,
        |wal| wal.bytes.truncate(31),
    ];
    for corrupt in corruptions {
        let fixture = fixture();
        committed_v1_over_main_v0(&fixture.root);
        let mut wal = Wal::read(&fixture.root);
        corrupt(&mut wal);
        wal.write(&fixture.root);
        assert_incompatible(&fixture);
    }
}

#[test]
fn committed_page_one_requires_valid_magic_and_matching_page_size() {
    for (offset, replacement) in [(0, [0, 0]), (16, 1_u16.to_be_bytes())] {
        let fixture = fixture();
        committed_v1_over_main_v0(&fixture.root);
        assert_eq!(check_unchanged(&fixture), Ok(PreflightStatus::Compatible));
        let mut wal = Wal::read(&fixture.root);
        let frame = wal
            .frames()
            .iter()
            .rposition(|(page, _)| *page == 1)
            .unwrap();
        let start = WAL_HEADER_BYTES + frame * wal.frame_len() + WAL_FRAME_HEADER_BYTES;
        wal.bytes[start + offset..start + offset + 2].copy_from_slice(&replacement);
        wal.reseal();
        wal.write(&fixture.root);
        assert_incompatible(&fixture);
    }
}

#[test]
fn a_wal_over_the_preflight_bound_is_refused_before_reading() {
    let fixture = fixture();
    committed_v1_over_main_v0(&fixture.root);
    let wal_length = std::fs::metadata(native(&fixture.root, WAL_NAME))
        .unwrap()
        .len();
    assert_eq!(
        verify_store_format_within(&fixture.root, V1_APP, V1, wal_length),
        Ok(PreflightStatus::Compatible)
    );
    let before = snapshot(fixture.parent.path());
    assert_eq!(
        verify_store_format_within(&fixture.root, V1_APP, V1, wal_length - 1),
        Err(CoreError::StoreIncompatible)
    );
    assert_eq!(snapshot(fixture.parent.path()), before);

    // The production bound, on a sparse file one byte past it.
    std::fs::OpenOptions::new()
        .write(true)
        .open(native(&fixture.root, WAL_NAME))
        .unwrap()
        .set_len(MAX_PREFLIGHT_WAL_BYTES + 1)
        .unwrap();
    assert_incompatible(&fixture);
}

// ---------------------------------------------------------------------------
// Unsafe files propagate the platform refusal.

#[test]
fn hard_linked_database_or_sidecar_is_a_platform_refusal() {
    for name in [DATABASE_NAME, WAL_NAME, SHM_NAME, JOURNAL_NAME] {
        let fixture = fixture();
        clean_store(&fixture.root, V1_APP, V1, true);
        let outside = fixture.parent.path().join("outside");
        if name == DATABASE_NAME {
            std::fs::hard_link(native(&fixture.root, name), &outside).unwrap();
        } else {
            std::fs::write(&outside, b"caller-owned bytes").unwrap();
            std::fs::hard_link(&outside, native(&fixture.root, name)).unwrap();
        }
        assert_platform(&fixture);
    }
}

#[cfg(unix)]
#[test]
fn symlinked_database_or_sidecar_is_a_platform_refusal() {
    for name in [DATABASE_NAME, WAL_NAME, SHM_NAME, JOURNAL_NAME] {
        let fixture = fixture();
        if name != DATABASE_NAME {
            clean_store(&fixture.root, V1_APP, V1, true);
        }
        let outside = fixture.parent.path().join("outside");
        std::fs::write(&outside, b"caller-owned bytes").unwrap();
        std::os::unix::fs::symlink(&outside, native(&fixture.root, name)).unwrap();
        assert_platform(&fixture);
        assert_eq!(std::fs::read(&outside).unwrap(), b"caller-owned bytes");
    }
}
