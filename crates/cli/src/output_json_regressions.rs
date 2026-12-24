use super::*;
use crate::commands::version_warning::CLI_ENGINE_VERSION_MISMATCH;

#[test]
fn raw_snapshots_preserve_values_but_escape_terminal_controls_in_both_envelopes() {
    let text = "line\n\r\t\u{8}\u{c}\u{1b}\u{7f}\u{85}\u{202e}\u{2069}\\n\\\\\n\\\"";
    let data = serde_json::json!({"phase":text,"cleanup":{"reason":text}});
    let raw = || serde_json::value::to_raw_value(&data).expect("snapshot");
    let failed = CommandOutcome::failure("jobs watch", ErrorInfo::new("timeout", "stale"))
        .with_raw_data(Some(raw()));
    for outcome in [CommandOutcome::success_raw("jobs watch", raw()), failed] {
        for warnings in [vec![], vec![CLI_ENGINE_VERSION_MISMATCH.to_owned()]] {
            let encoded = encode_json(&outcome, &warnings).expect("encode");
            let decoded: serde_json::Value = serde_json::from_str(&encoded).expect("one envelope");
            assert_eq!(decoded["data"], data);
            assert_eq!(decoded["warnings"], serde_json::json!(warnings));
            for code in [10, 13, 9, 8, 12, 27, 127, 133, 0x202e, 0x2069] {
                assert!(
                    encoded
                        .to_ascii_lowercase()
                        .contains(&format!("\\u{code:04x}")),
                    "{code}"
                );
            }
            assert!(
                !encoded
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '\u{202e}' | '\u{2069}'))
            );
        }
    }
}
