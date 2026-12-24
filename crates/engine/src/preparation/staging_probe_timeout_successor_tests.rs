use super::{ResolvedPreparationTarget, VerifyProbe, staging_probe_timeout};
use std::time::Duration;

#[test]
fn amended_partcrafter_torch_allowance_is_windows_runtime_only() {
    let amended_id = "rtp_3efc13d284eacf0e89f1d8a13b84e762e17b727eab43c7855ff032954bcc78fb";
    let runtime = ResolvedPreparationTarget::Runtime {
        runtime_id: amended_id.into(),
    };
    let model = ResolvedPreparationTarget::Model {
        runtime_id: amended_id.into(),
        model_id: "partcrafter".into(),
        variant: None,
    };
    let representative = ResolvedPreparationTarget::Runtime {
        runtime_id: "rtp_1093ad144e14ee886e0a41c08ffd5e3066ce6a0ea636bb4a9f84e8cd15b3a093".into(),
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

    assert_eq!(staging_probe_timeout(&runtime, &torch), approved);
    assert_eq!(staging_probe_timeout(&runtime, &torchvision), standard);
    assert_eq!(staging_probe_timeout(&model, &torch), standard);
    assert_eq!(staging_probe_timeout(&representative, &torch), standard);
}
