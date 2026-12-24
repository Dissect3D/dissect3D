use super::{
    FRAME_BYTES_MAX, FrameDecoder,
    message::decode_inbound,
    tests::{ATT, JOB, frame},
};
use crate::domain::publication_policy::CandidatePolicy;
use proptest::{prelude::*, test_runner::RngSeed};
use serde_json::json;

proptest! {
    #![proptest_config(ProptestConfig {
        cases:64, rng_seed:RngSeed::Fixed(0x1804), ..ProptestConfig::default()
    })]
    #[test]
    fn chunking_cannot_change_policy_or_lf_bound(limit in 1u16..=100, extra in 0usize..=1, cut in 0usize..=65536) {
        let policy = CandidatePolicy::new(limit).unwrap();
        let count = usize::from(limit) + extra;
        let file = json!({"relative_name":"file.obj","byte_length":1,"sha256":"a".repeat(64)});
        let mut line = frame("candidate",json!({"description_handle":"parts.json","files":vec![file;count]}),
            &[("job_id",JOB.into()),("attempt_id",ATT.into())]);
        prop_assert!(decode_inbound(&line.replace("\"byte_length\":1", "\"byte_length\":0"),policy).is_err());
        line.push_str(&" ".repeat(FRAME_BYTES_MAX-1-line.len()));
        line.push('\n');
        let mut decoder = FrameDecoder::default();
        let (a,b) = line.as_bytes().split_at(cut);
        decoder.push(a).unwrap();
        decoder.push(b).unwrap();
        decoder.finish().unwrap();
        prop_assert_eq!(decode_inbound(&decoder.next_frame().unwrap(),policy).is_ok(),extra==0);
        line.insert(0,' ');
        prop_assert!(decoder.push(line.as_bytes()).is_err());
    }
}
