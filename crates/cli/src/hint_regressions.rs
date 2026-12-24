use super::*;
use clap::Parser;

#[test]
fn detached_run_is_eligible_but_foreground_observation_is_silent() {
    let foreground = Cli::try_parse_from(["dissect3d", "run"]).expect("foreground run");
    let detached = Cli::try_parse_from(["dissect3d", "run", "--detach"]).expect("detached run");
    assert!(!hint_eligible(foreground.command.as_ref()));
    assert!(hint_eligible(detached.command.as_ref()));
}
