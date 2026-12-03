//! WE-P02.1 guardian verdict codec: the grammar, every malformed form it
//! rejects, and the guardian environment value. Runs on every host.
use super::*;

const NONCE: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const NONCE_HEX: &str = "00112233445566778899aabbccddeeff";

fn record(kind: GuardianVerdictKind) -> GuardianVerdictRecord {
    GuardianVerdictRecord {
        session_nonce: NONCE,
        worker: ProcessIdentity {
            pid: 4242,
            start_marker: "macos-start-1700000000-123456".into(),
        },
        kind,
    }
}

fn clean_text() -> String {
    format!(
        "D3D-GUARDIAN-VERDICT 1\nnonce {NONCE_HEX}\nworker 4242 macos-start-1700000000-123456\n\
         verdict CLEAN\n"
    )
}

#[test]
fn a_record_round_trips_in_the_exact_grammar() {
    let bytes = record(GuardianVerdictKind::Clean).encode().unwrap();
    assert_eq!(bytes, clean_text().into_bytes());
    assert_eq!(
        GuardianVerdictRecord::decode(&bytes),
        Some(record(GuardianVerdictKind::Clean))
    );
}

#[test]
fn a_fault_record_decodes_as_fault() {
    let bytes = record(GuardianVerdictKind::Fault).encode().unwrap();
    assert!(bytes.ends_with(b"verdict FAULT\n"));
    assert_eq!(
        GuardianVerdictRecord::decode(&bytes).map(|r| r.kind),
        Some(GuardianVerdictKind::Fault)
    );
}

#[test]
fn every_malformed_form_is_rejected() {
    let clean = clean_text();
    let lines: Vec<&str> = clean.lines().collect();
    let joined = |parts: &[&str]| parts.iter().map(|l| format!("{l}\n")).collect::<String>();
    let oversized = {
        let mut text = clean.clone();
        text.push_str(&"x".repeat(GUARDIAN_VERDICT_BYTES_MAX + 1 - text.len()));
        assert_eq!(text.len(), GUARDIAN_VERDICT_BYTES_MAX + 1);
        text
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("fifth line", format!("{clean}extra 1\n").into_bytes()),
        (
            "duplicate nonce line",
            joined(&[lines[0], lines[1], lines[1], lines[2], lines[3]]).into_bytes(),
        ),
        (
            "lines out of order",
            joined(&[lines[0], lines[2], lines[1], lines[3]]).into_bytes(),
        ),
        (
            "no final LF",
            clean.strip_suffix('\n').unwrap().as_bytes().to_vec(),
        ),
        ("CR bytes", clean.replace('\n', "\r\n").into_bytes()),
        ("non-ASCII", clean.replace("CLEAN", "CLÉAN").into_bytes()),
        ("257 bytes", oversized.into_bytes()),
        (
            "leading-zero pid",
            clean.replace("worker 4242", "worker 04242").into_bytes(),
        ),
        (
            "zero pid",
            clean.replace("worker 4242", "worker 0").into_bytes(),
        ),
        (
            "pid above i32",
            clean
                .replace("worker 4242", "worker 2147483648")
                .into_bytes(),
        ),
        (
            "bad marker",
            clean
                .replace("macos-start-1700000000-123456", "test-start-launch")
                .into_bytes(),
        ),
        (
            "marker without micros",
            clean
                .replace("macos-start-1700000000-123456", "macos-start-1700000000-")
                .into_bytes(),
        ),
        (
            "uppercase nonce",
            clean
                .replace(NONCE_HEX, &NONCE_HEX.to_uppercase())
                .into_bytes(),
        ),
        (
            "short nonce",
            clean.replace(NONCE_HEX, &NONCE_HEX[..30]).into_bytes(),
        ),
        (
            "unknown verdict",
            clean.replace("CLEAN", "MAYBE").into_bytes(),
        ),
        (
            "wrong version",
            clean.replace("VERDICT 1", "VERDICT 2").into_bytes(),
        ),
        ("empty", Vec::new()),
    ];
    for (name, bytes) in cases {
        assert_eq!(GuardianVerdictRecord::decode(&bytes), None, "{name}");
    }
}

#[test]
fn a_marker_over_64_bytes_is_rejected_both_ways() {
    let long = format!("macos-start-{}-1", "9".repeat(64));
    let mut over = record(GuardianVerdictKind::Clean);
    over.worker.start_marker = long.clone();
    assert!(matches!(over.encode(), Err(PlatformError::InvalidFile)));
    let text = clean_text().replace("macos-start-1700000000-123456", &long);
    assert_eq!(GuardianVerdictRecord::decode(text.as_bytes()), None);
}

#[test]
fn encode_refuses_identities_outside_the_grammar() {
    for (pid, marker) in [
        (0, "macos-start-1-0"),
        (2_147_483_648, "macos-start-1-0"),
        (4242, "test-start-launch"),
        (4242, "macos-start-1-0\nverdict CLEAN"),
    ] {
        let mut bad = record(GuardianVerdictKind::Clean);
        bad.worker = ProcessIdentity {
            pid,
            start_marker: marker.into(),
        };
        assert!(
            matches!(bad.encode(), Err(PlatformError::InvalidFile)),
            "{pid} {marker:?}"
        );
    }
}

#[test]
fn the_guardian_environment_value_is_fd_colon_nonce_and_nothing_else() {
    let value = guardian_verdict_env(7, &NONCE);
    assert_eq!(value, format!("7:{NONCE_HEX}"));
    assert_eq!(parse_guardian_verdict_env(&value), Some((7, NONCE)));
    for bad in [
        String::new(),
        "7".to_owned(),
        format!("07:{NONCE_HEX}"),
        format!("-7:{NONCE_HEX}"),
        format!("+7:{NONCE_HEX}"),
        format!(":{NONCE_HEX}"),
        format!("2147483648:{NONCE_HEX}"),
        format!("7:{}", NONCE_HEX.to_uppercase()),
        format!("7:{NONCE_HEX}0"),
        format!("7:{NONCE_HEX}:1"),
        format!("7 :{NONCE_HEX}"),
    ] {
        assert_eq!(parse_guardian_verdict_env(&bad), None, "{bad:?}");
    }
}
