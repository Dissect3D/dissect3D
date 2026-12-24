use super::{ResolvedPreparationTarget, VerifyProbe, staging_probe_timeout};
use std::time::Duration;

#[test]
fn fp16_allowance_requires_exact_windows_runtime_and_torch_import() {
    let id = "rtp_a7728455fca5978ae355e8bc90794115ef8b86c7bc85db49ba26016029235d78";
    let runtime = |id: &str| ResolvedPreparationTarget::Runtime {
        runtime_id: id.into(),
    };
    let model = ResolvedPreparationTarget::Model {
        runtime_id: id.into(),
        model_id: "partcrafter".into(),
        variant: None,
    };
    let import = |module: &str| VerifyProbe::ImportModule {
        module: module.into(),
    };
    let torch = import("torch");
    let standard = Duration::from_secs(60);
    let approved = Duration::from_secs(if cfg!(windows) { 120 } else { 60 });

    assert_eq!(staging_probe_timeout(&runtime(id), &torch), approved);
    assert_eq!(
        staging_probe_timeout(&runtime(&id.replace("d78", "d79")), &torch),
        standard
    );
    assert_eq!(
        staging_probe_timeout(&runtime(id), &import("torchvision")),
        standard
    );
    assert_eq!(staging_probe_timeout(&model, &torch), standard);
}
