use super::{ResolvedPreparationTarget, VerifyProbe, staging_probe_timeout};
use std::time::Duration;

#[test]
fn staging_torch_allowance_matches_only_the_pinned_windows_runtime_operation() {
    let production_id = "rtp_cca152dd077d09bcdf3dccc6ab3f9fec8ed5a499142ab7b2e1b856c4dacc66f9";
    let production = ResolvedPreparationTarget::Runtime {
        runtime_id: production_id.into(),
    };
    let other_runtime = ResolvedPreparationTarget::Runtime {
        runtime_id: "partcrafter.win-cuda@1.0".into(),
    };
    let model = ResolvedPreparationTarget::Model {
        runtime_id: production_id.into(),
        model_id: "partcrafter".into(),
        variant: None,
    };
    let torch = VerifyProbe::ImportModule {
        module: "torch".into(),
    };
    let torchvision = VerifyProbe::ImportModule {
        module: "torchvision".into(),
    };
    let standard = Duration::from_secs(60);
    let approved = if cfg!(windows) {
        Duration::from_secs(120)
    } else {
        standard
    };

    assert_eq!(staging_probe_timeout(&production, &torch), approved);
    assert_eq!(staging_probe_timeout(&production, &torchvision), standard);
    assert_eq!(staging_probe_timeout(&other_runtime, &torch), standard);
    assert_eq!(staging_probe_timeout(&model, &torch), standard);
}
