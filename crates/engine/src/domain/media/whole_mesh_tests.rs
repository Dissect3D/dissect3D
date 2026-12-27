use super::*;
use serde_json::{Value, json};
use std::time::Duration;

const FIXTURE: &[u8] = include_bytes!("../../../tests/fixtures/whole-mesh/triangle.glb");

fn modify(edit: impl FnOnce(&mut Value, &mut [u8])) -> Vec<u8> {
    let json_end = 20 + read32(FIXTURE, 12) as usize;
    let mut metadata: Value = serde_json::from_slice(&FIXTURE[20..json_end]).unwrap();
    let mut binary = FIXTURE[json_end + 8..].to_vec();
    edit(&mut metadata, &mut binary);
    pack_glb(serde_json::to_vec(&metadata).unwrap(), &binary)
}

fn pack_glb(mut json: Vec<u8>, binary: &[u8]) -> Vec<u8> {
    json.resize(json.len().next_multiple_of(4), b' ');
    let mut glb = b"glTF\x02\x00\x00\x00".to_vec();
    glb.extend(((28 + json.len() + binary.len()) as u32).to_le_bytes());
    glb.extend((json.len() as u32).to_le_bytes());
    glb.extend(b"JSON");
    glb.extend(json);
    glb.extend((binary.len() as u32).to_le_bytes());
    glb.extend(b"BIN\0");
    glb.extend(binary);
    glb
}

#[test]
fn whole_mesh_profile_accepts_a_self_contained_scene_and_enforces_deadline() {
    let valid = parse_whole_mesh_until(FIXTURE, Instant::now() + Duration::from_secs(1)).unwrap();
    assert_eq!(valid.vertex_count, 3);
    assert_eq!(valid.face_count, 1);
    assert_eq!(
        parse_whole_mesh_until(FIXTURE, Instant::now()),
        Err(MediaError::Deadline)
    );
}

#[test]
fn whole_mesh_profile_refuses_unsupported_scene_data_and_bad_geometry() {
    let deadline = Instant::now() + Duration::from_secs(2);
    for invalid in [
        modify(|meta, _| meta["buffers"][0]["uri"] = json!("https://example.invalid/mesh.bin")),
        modify(|meta, _| meta["nodes"][0]["translation"] = json!([0, 1, 0])),
        modify(|meta, _| meta["nodes"][0]["mesh"] = json!(1)),
        modify(|meta, _| meta["accessors"][0]["max"] = json!([1, 1, 99])),
        modify(|meta, _| meta["materials"] = json!([{}])),
        modify(|meta, _| meta["meshes"][0]["primitives"][0]["attributes"]["NORMAL"] = json!(0)),
        modify(|_, binary| binary[..4].copy_from_slice(&f32::NAN.to_le_bytes())),
        modify(|meta, binary| {
            meta["accessors"][0]["max"] = json!([1, 0, 0]);
            binary[28..32].fill(0);
        }),
        FIXTURE[..FIXTURE.len() - 1].to_vec(),
    ] {
        assert_eq!(
            parse_whole_mesh_until(&invalid, deadline),
            Err(MediaError::Invalid)
        );
    }
    let mut oversized = FIXTURE.to_vec();
    oversized.resize(dissect3d_api::RP01_ARTIFACT_BYTES_MAX as usize + 1, 0);
    assert_eq!(
        parse_whole_mesh_until(&oversized, deadline),
        Err(MediaError::Invalid)
    );
}

#[test]
fn whole_mesh_profile_refuses_duplicate_glb_metadata_keys() {
    let json_end = 20 + read32(FIXTURE, 12) as usize;
    let mut json = b"{\"scene\":0,".to_vec();
    json.extend(&FIXTURE[21..json_end]);
    let duplicate = pack_glb(json, &FIXTURE[json_end + 8..]);
    assert_eq!(
        parse_whole_mesh_until(&duplicate, Instant::now() + Duration::from_secs(1)),
        Err(MediaError::Invalid)
    );
}
