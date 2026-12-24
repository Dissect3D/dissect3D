//! Enforced input-capture capacity limits shared by the store and input capture.
//! `inputs::policy` re-exports them and advertises them in the capability.

pub(crate) const ACCEPTED_INPUT_MEDIA_TYPES: [&str; 7] = [
    "application/octet-stream",
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/x-exr",
    "model/obj",
    "model/gltf-binary",
];

pub(crate) const MAX_INPUT_BYTES: u64 = 268_435_456;
pub(crate) const OPENCV_PNG_ALPHA_VALIDATOR_ID: &str = "dissect3d.png-alpha.opencv-4-11";
pub(crate) const OPENCV_PNG_ALPHA_VALIDATOR_REVISION: &str = "1";

pub(crate) fn opencv_png_alpha_validator(validator: &dissect3d_api::DeclarationValue) -> bool {
    validator["id"] == OPENCV_PNG_ALPHA_VALIDATOR_ID
        && validator["revision"] == OPENCV_PNG_ALPHA_VALIDATOR_REVISION
}

/// Part-set worker input members and manifest provenance identities per attempt.
pub(crate) const PART_SET_ATTEMPT_INPUTS_MAX: usize = 16;
pub(crate) const MAX_UPLOADS: i64 = 2;
pub(crate) const MAX_STAGING_BYTES: u64 = 2_147_483_648;
pub(crate) const MAX_INPUT_ROWS: i64 = 1_024;
pub(crate) const UPLOAD_TTL_MS: i64 = 86_400_000;
pub(crate) const UPLOAD_METADATA_RESERVE_BYTES: u64 = 4_194_304;
pub(crate) const STORAGE_FREE_RESERVE_BYTES: u64 = 1_073_741_824;
