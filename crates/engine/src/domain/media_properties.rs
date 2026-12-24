use crate::submission::media::{
    inspect_input_bytes, parse_glb_until, parse_part_set_obj_until,
    tests::{glb, png},
};
use proptest::{prelude::*, test_runner::RngSeed};
use std::time::{Duration, Instant};

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64, rng_seed: RngSeed::Fixed(0x1803), ..ProptestConfig::default()
    })]
    #[test]
    fn truncated_media_and_false_lengths_are_refused(n in 0usize..10000, length in 0x80000000u32..=u32::MAX) {
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut image = png(2, 2, &[0; 7], false);
        let mut mesh = glb(false,0,0.0);
        let obj = b"v 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3";
        prop_assert!(inspect_input_bytes("image/png",&image,deadline).is_ok());
        prop_assert!(parse_glb_until(&mesh,deadline).is_ok());
        prop_assert!(parse_part_set_obj_until(obj,deadline).is_ok());
        prop_assert!(inspect_input_bytes("image/png",&image[..n%image.len()],deadline).is_err());
        prop_assert!(parse_glb_until(&mesh[..n%mesh.len()],deadline).is_err());
        prop_assert!(parse_part_set_obj_until(&obj[..n%obj.len()],deadline).is_err());
        image[8..12].copy_from_slice(&length.to_be_bytes());
        mesh[8..12].copy_from_slice(&length.to_le_bytes());
        prop_assert!(inspect_input_bytes("image/png",&image,deadline).is_err());
        prop_assert!(parse_glb_until(&mesh,deadline).is_err());
        prop_assert!(Instant::now() < deadline);
    }
}
