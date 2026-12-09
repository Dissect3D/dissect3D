use super::*;
use crate::RootPurpose;

fn root() -> (tempfile::TempDir, OwnedRoot) {
    let parent = tempfile::tempdir().unwrap();
    let root =
        OwnedRoot::create_private(&parent.path().join("root"), RootPurpose::EngineData).unwrap();
    (parent, root)
}

fn digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn exists(root: &OwnedRoot, relative: &str) -> bool {
    root.file_metadata(&RelativePath::parse(relative).unwrap())
        .is_ok()
}

fn partial(sha: &str) -> String {
    format!("{BLOB_DIRECTORY}/{sha}.partial")
}

fn published(sha: &str) -> String {
    format!("{BLOB_DIRECTORY}/{sha}")
}

#[test]
fn publishes_only_after_digest_and_length_match() {
    let (_parent, root) = root();
    let bytes = vec![7_u8; 200_000];
    let sha = digest(&bytes);
    let mut stager = root
        .begin_blob_with_margin(&sha, bytes.len() as u64, 0)
        .unwrap();
    stager.write_chunk(&bytes[..70_000]).unwrap();
    assert!(exists(&root, &partial(&sha)));
    assert!(!exists(&root, &published(&sha)));
    stager.write_chunk(&bytes[70_000..]).unwrap();
    let blob = stager.finish().unwrap();
    assert_eq!(blob.relative_path().as_str(), published(&sha));
    assert_eq!((blob.sha256(), blob.length()), (sha.as_str(), 200_000));
    assert!(!exists(&root, &partial(&sha)));
    assert_eq!(
        root.verified_blob(&sha, bytes.len() as u64).unwrap(),
        Some(blob)
    );
    let stored = root
        .read_file(&RelativePath::parse(published(&sha)).unwrap(), 300_000)
        .unwrap();
    assert_eq!(stored, bytes);
}

#[test]
fn digest_mismatch_and_truncated_or_oversized_streams_remove_the_partial() {
    let (_parent, root) = root();
    let bytes = b"declared weights".to_vec();
    let sha = digest(&bytes);
    let length = bytes.len() as u64;

    let mut wrong = root.begin_blob_with_margin(&sha, length, 0).unwrap();
    wrong.write_chunk(b"declared WEIGHTS").unwrap();
    assert_eq!(wrong.finish(), Err(BlobError::DigestMismatch));

    let mut truncated = root.begin_blob_with_margin(&sha, length, 0).unwrap();
    truncated.write_chunk(&bytes[..4]).unwrap();
    assert_eq!(truncated.finish(), Err(BlobError::LengthMismatch));

    let mut oversized = root.begin_blob_with_margin(&sha, length, 0).unwrap();
    oversized.write_chunk(&bytes).unwrap();
    assert_eq!(oversized.write_chunk(b"!"), Err(BlobError::LengthMismatch));
    assert!(!exists(&root, &partial(&sha)));
    oversized.abandon().unwrap();

    assert!(!exists(&root, &partial(&sha)));
    assert!(!exists(&root, &published(&sha)));
    assert_eq!(root.verified_blob(&sha, length), Ok(None));
}

#[test]
fn close_before_rename_and_enospc_cleanup() {
    let (_parent, root) = root();
    let bytes = vec![1_u8; 1024];
    let sha = digest(&bytes);
    let retained = [
        RelativePath::parse("inputs/content/retained").unwrap(),
        RelativePath::parse("results/objects/retained").unwrap(),
        RelativePath::parse("installations/models/model/retained").unwrap(),
    ];
    for path in &retained {
        root.write_recovery_record(path, b"retained").unwrap();
    }
    // Pre-reservation: refused before anything is created.
    assert_eq!(
        root.begin_blob_with_margin(&sha, 1024, u64::MAX - 1024)
            .err(),
        Some(BlobError::InsufficientSpace)
    );
    assert!(!exists(&root, &partial(&sha)));
    // A full filesystem mid-stream removes the partial and publishes nothing.
    let mut stager = root.begin_blob_with_margin(&sha, 1024, 0).unwrap();
    stager.write_chunk(&bytes[..512]).unwrap();
    let full = stager.write_chunk_with(&bytes[512..], |_, _| {
        Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
    });
    assert_eq!(full, Err(BlobError::InsufficientSpace));
    assert!(!exists(&root, &partial(&sha)));
    assert_eq!(
        stager.write_chunk(&bytes[512..]),
        Err(BlobError::Storage(PlatformError::InvalidFile))
    );
    stager.abandon().unwrap();
    assert!(!exists(&root, &published(&sha)));
    for path in &retained {
        assert_eq!(root.read_file(path, 8).unwrap(), b"retained");
    }
    // A successful publish leaves one name with one link: the partial name
    // was closed and retired before the blob became visible.
    let mut stager = root.begin_blob_with_margin(&sha, 1024, 0).unwrap();
    stager.write_chunk(&bytes).unwrap();
    stager.finish().unwrap();
    assert!(!exists(&root, &partial(&sha)));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file = root
            .open_read_only(&RelativePath::parse(published(&sha)).unwrap())
            .unwrap();
        assert_eq!(file.metadata().unwrap().nlink(), 1);
    }
}

#[test]
fn a_published_digest_is_reused_and_never_rewritten() {
    let (_parent, root) = root();
    let bytes = b"shared shard".to_vec();
    let sha = digest(&bytes);
    let length = bytes.len() as u64;
    let mut first = root.begin_blob_with_margin(&sha, length, 0).unwrap();
    // A live partial is never taken over by a second stager.
    assert_eq!(
        root.begin_blob_with_margin(&sha, length, 0).err(),
        Some(BlobError::PartialExists)
    );
    first.write_chunk(&bytes).unwrap();
    let mut second_stager = None;
    // Publication races: a stager that began before the first published
    // finds the digest published at finish and keeps the existing blob.
    let first = {
        let published = first.finish().unwrap();
        let mut second = root.begin_blob_with_margin(&sha, length, 0).unwrap();
        second.write_chunk(&bytes).unwrap();
        second_stager.replace(second);
        published
    };
    assert_eq!(second_stager.unwrap().finish().unwrap(), first);
    assert!(!exists(&root, &partial(&sha)));
    // A published blob whose bytes changed is never reported as verified.
    std::fs::OpenOptions::new()
        .write(true)
        .open(root.path().join(published(&sha)))
        .and_then(|mut file| std::io::Write::write_all(&mut file, b"SHARED"))
        .unwrap();
    assert_eq!(
        root.verified_blob(&sha, length),
        Err(BlobError::DigestMismatch)
    );
    assert_eq!(
        root.verified_blob(&sha, length + 1),
        Err(BlobError::LengthMismatch)
    );
}

#[test]
fn malformed_specs_and_stale_partials() {
    let (_parent, root) = root();
    let upper = "A".repeat(64);
    for (sha, length) in [(upper.as_str(), 1), ("abc", 1), (&*"a".repeat(64), 0)] {
        assert_eq!(
            root.begin_blob_with_margin(sha, length, 0).err(),
            Some(BlobError::InvalidSpec),
            "{sha}"
        );
        assert_eq!(root.verified_blob(sha, length), Err(BlobError::InvalidSpec));
    }
    // An interrupted attempt's partial blocks staging until the in-flight
    // owner discards it; it is replaced, never appended to.
    let bytes = b"fresh".to_vec();
    let sha = digest(&bytes);
    let mut stale = root.begin_blob_with_margin(&sha, 5, 0).unwrap();
    stale.write_chunk(b"st").unwrap();
    drop(stale);
    assert!(exists(&root, &partial(&sha)));
    assert_eq!(
        root.begin_blob_with_margin(&sha, 5, 0).err(),
        Some(BlobError::PartialExists)
    );
    root.discard_partial_blob(&sha).unwrap();
    let mut fresh = root.begin_blob_with_margin(&sha, 5, 0).unwrap();
    fresh.write_chunk(&bytes).unwrap();
    assert_eq!(fresh.finish().unwrap().length(), 5);
}

#[cfg(unix)]
#[test]
fn visible_bytes_cannot_mask_a_failed_final_barrier() {
    let (_parent, root) = root();
    let bytes = b"verified data";
    let sha = digest(bytes);
    let length = bytes.len() as u64;
    let mut stager = root.begin_blob_with_margin(&sha, length, 0).unwrap();
    stager.write_chunk(bytes).unwrap();
    let result = stager.finish_with_checkpoint(|step| {
        if step == PublicationStep::FinalSync {
            assert!(exists(&root, &published(&sha)));
            assert!(!exists(&root, &partial(&sha)));
            return Err(PlatformError::Io);
        }
        Ok(())
    });
    assert_eq!(result, Err(BlobError::Storage(PlatformError::Io)));
}

#[cfg(unix)]
#[test]
fn real_no_overwrite_collision_reuses_the_winner() {
    let (_parent, root) = root();
    let bytes = b"real collision";
    let sha = digest(bytes);
    let length = bytes.len() as u64;
    let mut stager = root.begin_blob_with_margin(&sha, length, 0).unwrap();
    stager.write_chunk(bytes).unwrap();
    let destination = RelativePath::parse(published(&sha)).unwrap();
    let mut winner = None;
    let blob = stager
        .finish_with_checkpoint(|step| {
            if step == PublicationStep::Publish {
                root.write_recovery_record(&destination, bytes)?;
                use std::os::unix::fs::MetadataExt;
                winner = Some(root.open_read_only(&destination)?.metadata().unwrap().ino());
            }
            Ok(())
        })
        .unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(
        root.open_read_only(blob.relative_path())
            .unwrap()
            .metadata()
            .unwrap()
            .ino(),
        winner.unwrap()
    );
    assert!(!exists(&root, &partial(&sha)));
}

#[cfg(unix)]
#[test]
fn blob_publication_exit_child() {
    let (Some(path), Ok(phase)) = (
        std::env::var_os("DISSECT3D_BLOB_CRASH_ROOT"),
        std::env::var("DISSECT3D_BLOB_CRASH_PHASE"),
    ) else {
        return;
    };
    let root = OwnedRoot::open(std::path::Path::new(&path), RootPurpose::EngineData).unwrap();
    let bytes = b"restart blob";
    let sha = digest(bytes);
    let mut stager = root
        .begin_blob_with_margin(&sha, bytes.len() as u64, 0)
        .unwrap();
    stager.write_chunk(bytes).unwrap();
    let _ = stager.finish_with_checkpoint(|step| {
        if phase == format!("{step:?}") {
            std::process::exit(75);
        }
        Ok(())
    });
    panic!("child missed checkpoint");
}

#[cfg(unix)]
#[test]
fn restart_recovers_each_unix_publication_window() {
    use std::os::unix::fs::MetadataExt;
    let bytes = b"restart blob";
    let sha = digest(bytes);
    for (step, links) in [
        ("Publish", None),
        ("NamespaceSync", Some(2)),
        ("FinalSync", Some(1)),
    ] {
        let (_parent, root) = root();
        let path = root.path().to_owned();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "preparation_files::tests::blob_publication_exit_child",
            ])
            .env("DISSECT3D_BLOB_CRASH_ROOT", &path)
            .env("DISSECT3D_BLOB_CRASH_PHASE", step)
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(75));
        drop(root);
        let reopened = OwnedRoot::open(&path, RootPurpose::EngineData).unwrap();
        assert_eq!(
            std::fs::metadata(path.join(published(&sha)))
                .ok()
                .map(|m| m.nlink()),
            links
        );
        reopened.discard_partial_blob(&sha).unwrap();
        assert!(!exists(&reopened, &partial(&sha)));
        assert_eq!(
            reopened
                .verified_blob(&sha, bytes.len() as u64)
                .unwrap()
                .is_some(),
            links.is_some(),
            "{step}",
        );
    }
}

#[test]
fn disk_full_during_data_barrier_removes_partial_and_refuses_publication() {
    let (_parent, root) = root();
    let bytes = b"write succeeded but sync failed";
    let sha = digest(bytes);
    let length = bytes.len() as u64;
    let mut stager = root.begin_blob_with_margin(&sha, length, 0).unwrap();
    stager.write_chunk(bytes).unwrap();
    let result = stager.finish_with_checkpoint(|step| {
        if step == PublicationStep::DataSync {
            return Err(PlatformError::StorageFull);
        }
        Ok(())
    });
    assert_eq!(result, Err(BlobError::InsufficientSpace));
    assert!(!exists(&root, &partial(&sha)));
    assert_eq!(root.verified_blob(&sha, length), Ok(None));
}

#[test]
fn a_large_refused_publication_returns_to_bounded_staging_sweep() {
    let (_parent, root) = root();
    let stage = RelativePath::parse("staging/prep/op_fixture").unwrap();
    let published =
        RelativePath::parse("installations/runtimes/rtp_fixture/rel_op_fixture").unwrap();
    for index in 0..70 {
        let path = RelativePath::parse(format!("{}/runtime/file-{index}", stage.as_str())).unwrap();
        root.write_atomic(&path, b"candidate").unwrap();
    }
    publish_immutable_dir(&root, &stage, &published).unwrap();
    return_preparation_candidate(&root, &published, &stage).unwrap();
    assert!(!root.path_for_native_vfs(&published).exists());
    let mut sweep = StagingSweep::default();
    let first = sweep_staging_dir_bounded(&root, &mut sweep).unwrap();
    assert_eq!(first.visited, 64);
    assert!(!first.exhausted);
    let second = sweep_staging_dir_bounded(&root, &mut sweep).unwrap();
    assert!(second.exhausted);
    assert_eq!(first.refused + second.refused, 0);
    assert!(!root.path_for_native_vfs(&stage).exists());
}
