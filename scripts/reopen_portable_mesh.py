"""Read a whole-mesh GLB export using only the Python standard library."""

import argparse
import hashlib
import json
from pathlib import Path
import struct


FEATURE = "result_publication.whole-mesh-1.0"
ARTIFACT_MAX = 1_048_576
MANIFEST_MAX = 262_144


def read_bounded(path, limit):
    with path.open("rb") as source:
        data = source.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError(f"invalid size for {path.name}")
    return data


def unique_members(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON member: {key}")
        result[key] = value
    return result


def decode_mesh(data):
    magic, version, total, json_bytes, json_type = struct.unpack_from("<4sIII4s", data)
    if (magic, version, total, json_type) != (b"glTF", 2, len(data), b"JSON"):
        raise ValueError("invalid GLB header")
    binary_header = 20 + json_bytes
    metadata = json.loads(data[20:binary_header], object_pairs_hook=unique_members)
    bin_bytes, bin_type = struct.unpack_from("<I4s", data, binary_header)
    binary = data[binary_header + 8:]
    if bin_type != b"BIN\0" or bin_bytes != len(binary) or json_bytes % 4:
        raise ValueError("invalid GLB chunks")
    scene = metadata["scenes"][metadata["scene"]]
    node = metadata["nodes"][scene["nodes"][0]]
    mesh = metadata["meshes"][node["mesh"]]
    primitive, = mesh["primitives"]
    accessor = metadata["accessors"][primitive["attributes"]["POSITION"]]
    view = metadata["bufferViews"][accessor["bufferView"]]
    if (node != {"mesh": 0} or primitive != {"attributes": {"POSITION": 0}}
            or accessor["type"] != "VEC3" or accessor["componentType"] != 5126
            or len(binary) != accessor["count"] * 12 or len(binary) != view["byteLength"]
            or len(binary) == 0 or len(binary) % 36):
        raise ValueError("unsupported position-only GLB layout")
    return list(struct.iter_unpack("<3f", binary))


def reopen(folder):
    manifest_bytes = read_bounded(folder / "manifest.json", MANIFEST_MAX)
    manifest = json.loads(manifest_bytes, object_pairs_hook=unique_members)
    if manifest["manifest_version"] != "1.0" or manifest["required_features"] != [FEATURE]:
        raise ValueError("unsupported manifest profile")
    artifact, = manifest["files"]
    captured, = manifest["provenance"]["input_identities"]
    if (artifact["filename"], artifact["media_type"], artifact["format"]) != (
        "mesh.glb", "model/gltf-binary", "glb"
    ):
        raise ValueError("unexpected artifact type or name")
    data = read_bounded(folder / "mesh.glb", ARTIFACT_MAX)
    digest = hashlib.sha256(data).hexdigest()
    if any(record["sha256"] != digest or record["byte_length"] != len(data)
           for record in (artifact, captured)):
        raise ValueError("GLB differs from the manifest or recorded input")
    vertices = decode_mesh(data)
    return {
        "result_id": manifest["result_id"],
        "artifact_id": artifact["artifact_id"],
        "input_id": captured["input_id"],
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "sha256": digest,
        "vertex_count": len(vertices),
        "triangle_count": len(vertices) // 3,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("recaptured_export", type=Path, nargs="?")
    args = parser.parse_args()
    try:
        source = reopen(args.export)
        if args.recaptured_export is None:
            print(json.dumps(source, indent=2))
            return
        destination = reopen(args.recaptured_export)
        if (source["sha256"] != destination["sha256"]
                or source["input_id"] == destination["input_id"]
                or source["result_id"] == destination["result_id"]):
            raise ValueError("exports do not match a separate verified recapture")
        print(json.dumps({"source": source, "recapture": destination}, indent=2))
    except (OSError, ValueError, KeyError, IndexError, TypeError, struct.error) as exc:
        parser.exit(1, f"Cannot reopen export: {exc}\n")


if __name__ == "__main__":
    main()
