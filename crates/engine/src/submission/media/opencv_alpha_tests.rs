use super::*;
use std::time::Duration;

macro_rules! vector {
    ($name:literal, $accepted:literal) => {
        (
            $name,
            include_bytes!(concat!(
                "../../../tests/fixtures/alpha-admission/",
                $name,
                ".png"
            ))
            .as_slice(),
            $accepted,
        )
    };
}

#[test]
fn opencv_alpha_matches_the_pinned_png_vectors() {
    for (label, png, expected) in [
        vector!("dark-control", true),
        vector!("half-way-conflict", false),
        vector!("rgba16-2x-dark-tie", false),
        vector!("rgba16-2x-light-tie", true),
        vector!("rgba8-fractional-dark", true),
        vector!("rgba8-fractional-light", true),
        vector!("rgba16-fractional-dark", true),
        vector!("rgba8-integer-3x", false),
        vector!("rgba8-thin", false),
        vector!("rgba16-cutoffs", true),
        vector!("rgba16-below-light-cutoff", false),
    ] {
        let media = inspect_input_for_admission(
            "image/png",
            png,
            Instant::now() + Duration::from_secs(5),
            true,
        )
        .unwrap();
        let InspectedMedia::Raster { alpha, .. } = media else {
            panic!("{label} did not decode as PNG");
        };
        assert_eq!(alpha.valid_bimodal(true), expected, "{label}");
    }
}

#[test]
fn opencv_alpha_preserves_legacy_classification_on_the_same_png() {
    let (_, png, _) = vector!("half-way-conflict", false);
    for requested in [false, true] {
        let media = inspect_input_for_admission(
            "image/png",
            png,
            Instant::now() + Duration::from_secs(5),
            requested,
        )
        .unwrap();
        assert!(matches!(media, InspectedMedia::Raster { alpha, .. }
                         if alpha.valid_bimodal(false) && !alpha.valid_bimodal(true)));
    }
}
