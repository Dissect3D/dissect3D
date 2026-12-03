use super::*;
use std::io::{Cursor, Read};

fn command() -> ProbeCommand {
    ProbeCommand {
        executable: std::env::current_exe().unwrap(),
        args: vec!["--probe".into()],
        env: vec![("KEY".into(), "value".into())],
        timeout: Duration::from_secs(1),
        max_stdout_bytes: DEFAULT_PROBE_MAX_OUTPUT_BYTES,
        max_stderr_bytes: DEFAULT_PROBE_MAX_OUTPUT_BYTES,
    }
}

fn refused(command: &ProbeCommand) -> bool {
    matches!(command.validate(), Err(ProbeError::InvalidCommand(_)))
}

#[test]
fn a_well_formed_command_validates() {
    assert!(command().validate().is_ok());
}

#[test]
fn validation_refuses_relative_or_empty_executables() {
    let mut empty = command();
    empty.executable = PathBuf::new();
    assert!(refused(&empty));
    let mut relative = command();
    relative.executable = PathBuf::from("probe");
    assert!(refused(&relative));
}

#[test]
fn validation_refuses_nul_bytes_and_malformed_environment_names() {
    let mut argument = command();
    argument.args.push("a\0b".into());
    assert!(refused(&argument));
    let mut key = command();
    key.env.push(("K\0".into(), "v".into()));
    assert!(refused(&key));
    let mut value = command();
    value.env.push(("K".into(), "v\0".into()));
    assert!(refused(&value));
    let mut empty_key = command();
    empty_key.env.push(("".into(), "v".into()));
    assert!(refused(&empty_key));
    let mut equals = command();
    equals.env.push(("A=B".into(), "v".into()));
    assert!(refused(&equals));
}

#[test]
fn validation_refuses_zero_or_unbounded_limits() {
    let mut timeout = command();
    timeout.timeout = Duration::ZERO;
    assert!(refused(&timeout));
    let mut stdout = command();
    stdout.max_stdout_bytes = 0;
    assert!(refused(&stdout));
    let mut huge_stdout = command();
    huge_stdout.max_stdout_bytes = MAX_PROBE_OUTPUT_BYTES + 1;
    assert!(refused(&huge_stdout));
    let mut huge_stderr = command();
    huge_stderr.max_stderr_bytes = MAX_PROBE_OUTPUT_BYTES + 1;
    assert!(refused(&huge_stderr));
}

#[test]
fn bounded_reader_keeps_the_limit_flags_overflow_and_drains_the_rest() {
    let mut source = Cursor::new(vec![b'x'; 70_000]);
    let (kept, truncated) = read_bounded(&mut source, DEFAULT_PROBE_MAX_OUTPUT_BYTES).unwrap();
    assert_eq!(kept.len(), DEFAULT_PROBE_MAX_OUTPUT_BYTES);
    assert!(truncated);
    assert_eq!(source.position(), 70_000, "excess bytes must be drained");
}

#[test]
fn bounded_reader_accepts_output_exactly_at_the_limit() {
    let mut source = Cursor::new(vec![b'x'; 16]);
    let (kept, truncated) = read_bounded(&mut source, 16).unwrap();
    assert_eq!(kept.len(), 16);
    assert!(!truncated);
}

#[test]
fn bounded_reader_with_zero_limit_discards_everything() {
    let mut source = Cursor::new(b"diagnostic".to_vec());
    let (kept, truncated) = read_bounded(&mut source, 0).unwrap();
    assert!(kept.is_empty());
    assert!(truncated);
}

#[test]
fn bounded_reader_retries_interrupted_reads() {
    struct Interrupting(bool, Cursor<Vec<u8>>);
    impl Read for Interrupting {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if !self.0 {
                self.0 = true;
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            self.1.read(buffer)
        }
    }
    let mut source = Interrupting(false, Cursor::new(b"ok".to_vec()));
    let (kept, truncated) = read_bounded(&mut source, 16).unwrap();
    assert_eq!(kept, b"ok");
    assert!(!truncated);
}
