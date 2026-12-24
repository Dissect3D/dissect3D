use super::InputRepresentation;
use crate::submission::media::{AlphaAssessment, ChannelLayout, InspectedMedia};

fn raster(channels: ChannelLayout, alpha: AlphaAssessment) -> InspectedMedia {
    InspectedMedia::Raster {
        width: 2,
        height: 2,
        alpha,
        channels,
    }
}

#[test]
fn png_truecolor_requires_png_and_color_channels() {
    let representation = InputRepresentation::parse("png_truecolor").unwrap();
    for alpha in [
        AlphaAssessment::NoAlpha,
        AlphaAssessment::ValidBimodalForeground,
    ] {
        let truecolor = raster(ChannelLayout::Color, alpha);
        assert!(representation.matches("image/png", &truecolor));
        assert!(!representation.matches("image/webp", &truecolor));
        assert!(!representation.matches("image/png", &raster(ChannelLayout::Indexed, alpha)));
        assert!(!representation.matches("image/png", &raster(ChannelLayout::Luma, alpha)));
    }
}

#[test]
fn png_truecolor_opt_in_preserves_legacy_palette_support() {
    let opaque = raster(ChannelLayout::Indexed, AlphaAssessment::NoAlpha);
    let transparent = raster(
        ChannelLayout::Indexed,
        AlphaAssessment::ValidBimodalForeground,
    );
    assert!(
        InputRepresentation::parse("rgb")
            .unwrap()
            .matches("image/png", &opaque)
    );
    assert!(
        InputRepresentation::parse("rgba")
            .unwrap()
            .matches("image/png", &transparent)
    );
}
