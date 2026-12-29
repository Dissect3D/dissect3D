"""Assemble the maintainer-side native Windows evaluation wheel and overlay."""

import argparse
import base64
import csv
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import tomllib
from urllib.parse import urlsplit
from urllib.request import urlopen
from zipfile import ZipFile, ZipInfo


PACKAGING = Path(__file__).resolve().parent
PROJECT = tomllib.loads((PACKAGING / "pyproject.toml").read_text(encoding="utf-8"))
CONFIG = PROJECT["tool"]["dissect3d"]["bundle"]
PROJECT_ROOT = PACKAGING.parents[2]
HOST_FILES = CONFIG["host-files"]
DLLS = ("msvcp140.dll", "vcomp140.dll")
SITE_PACKAGES = "Lib/site-packages/"
PUBLISHER_TRANSFORMER = "models/transformers/partcrafter_transformer.py"


# One acceptance covers both acquisition paths. Bump the revision whenever
# substantive terms change, even when the displayed summary stays the same.
LICENSE_NOTICE = (
    "Accept license: PartCrafter v1. Dissect3D applies the Tencent Hunyuan Community License Agreement "
    "and Acceptable Use Policy provisionally to this integration. No use in the European Union. "
    "Do not use, reproduce, modify, distribute or display covered outputs or results in the EU. "
    "Commercial conditions and restrictions on improving other large language models apply. "
    "Review all component terms in models show and runtimes show. Agreement and policy: "
    "https://github.com/wgsxm/PartCrafter/blob/3d773bf02fad51c7ab31a5615573fec93b287b30/"
    "src/models/transformers/partcrafter_transformer.py"
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def text_file(path):
    return path.read_text(encoding="utf-8").encode("utf-8")


def write_zip(path, entries):
    names = set()
    for name in entries:
        relative = PurePosixPath(name)
        if (relative.is_absolute() or relative.as_posix() != name or ".." in relative.parts
                or "\\" in name or ":" in name or name.lower() in names):
            raise ValueError(f"invalid or duplicate archive member: {name}")
        names.add(name.lower())
    with ZipFile(path, "x") as archive:
        for name, data in sorted(entries.items()):
            entry = ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data)
    return path


def write_wheel(output, source):
    project = PROJECT["project"]
    package = project["name"].replace("-", "_")
    version = project["version"]
    stem = f"{package}-{version}"
    dist = stem + ".dist-info"
    members = {
        "partcrafter_adapter.py": text_file(source / "partcrafter_adapter.py"),
        f"{dist}/METADATA": (
            "Metadata-Version: 2.4\n"
            f"Name: {project['name']}\nVersion: {version}\n"
            f"Summary: {project['description']}\n"
            f"Requires-Python: {project['requires-python']}\n"
            f"License-Expression: {project['license']}\n"
            "License-File: LICENSE\nLicense-File: NOTICE\n"
        ).encode("utf-8"),
        f"{dist}/licenses/LICENSE": text_file(PROJECT_ROOT / "LICENSE"),
        f"{dist}/licenses/NOTICE": text_file(PROJECT_ROOT / "NOTICE"),
        f"{dist}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = io.StringIO(newline="")
    writer = csv.writer(record, lineterminator="\n")
    for name, data in sorted(members.items()):
        wheel_hash = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
        writer.writerow((name, "sha256=" + wheel_hash.decode("ascii"), len(data)))
    writer.writerow((f"{dist}/RECORD", "", ""))
    members[f"{dist}/RECORD"] = record.getvalue().encode("utf-8")
    return write_zip(output / f"{stem}-py3-none-any.whl", members)


def host_members(host):
    return {name: text_file(host / name) for name in HOST_FILES}


def host_digest(members):
    return digest(b"".join(name.encode() + b"\n" + members[name] + b"\n" for name in HOST_FILES))


def write_overlay(output, source, host, crt, notices):
    if set(crt) != set(DLLS) or any(not data for data in crt.values()):
        raise ValueError("the pinned overlay requires both app-local VC++ DLLs")
    backend = source / "partcrafter_object"
    members = {SITE_PACKAGES + file.relative_to(source).as_posix(): text_file(file)
               for file in backend.rglob("*.py")
               if file.relative_to(backend).as_posix().lower() != PUBLISHER_TRANSFORMER}
    for file in ("LICENSE", "LICENSE-TripoSG", "LICENSE-Apache-2.0", "NOTICE", "PROVENANCE.md"):
        members[SITE_PACKAGES + "partcrafter_object/" + file] = text_file(backend / file)
    members.update({SITE_PACKAGES + "dissect3d_adapter_host/" + name: data
                    for name, data in host_members(host).items()})
    members.update(crt)
    members.update({"dissect3d-notices/" + name: data for name, data in notices.items()})
    for name in ("LICENSE", "NOTICE"):
        members["dissect3d-notices/" + name] = text_file(PROJECT_ROOT / name)
    return write_zip(output / "partcrafter-overlay-win-amd64.zip", members)


def identify(path):
    with path.open("rb") as stream:
        checksum = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"filename": path.name, "sha256": checksum, "byte_length": path.stat().st_size}


def canonical(document):
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def approved_origin(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.query or parsed.fragment):
        raise ValueError("maintainer package sources must be credential-free HTTPS URLs")
    return url.rstrip("/")


def verify_published_inputs(origin, manifest):
    for artifact in manifest["artifacts"]:
        url = origin + "/" + artifact["filename"]
        with urlopen(url, timeout=30) as source:
            if urlsplit(source.geturl()).scheme != "https":
                raise ValueError("package origin redirected outside HTTPS")
            data = source.read(artifact["byte_length"] + 1)
        if len(data) != artifact["byte_length"] or digest(data) != artifact["sha256"]:
            raise ValueError(f"remote artifact does not match its local pin: {artifact['filename']}")


def assemble_catalog(output, catalog, runtime_lock, assets_lock, archive_dir, origin):
    origin = approved_origin(origin)
    base = runtime_lock["python_spec"]
    interpreter = runtime_lock["interpreter"]
    if (interpreter["role"] != "interpreter_archive" or interpreter["version"] != base["version"]
            or interpreter["sha256"] != base["sha256"] or base["abi"] != "cp311"
            or base["architecture"] != "x86_64-pc-windows-msvc"):
        raise ValueError("interpreter archive and Python identity disagree")
    local = runtime_lock["local_package"]
    if local["host_closure_sha256"] != CONFIG["host-closure-sha256"]:
        raise ValueError("incompatible sealed host closure")
    wheels = runtime_lock["runtime_wheels"]
    components = [interpreter]
    for wheel in wheels:
        if (wheel["role"] != "wheel" or not wheel["filename"].endswith(".whl")
                or wheel["name"] == "torch-cluster"):
            raise ValueError("evaluation closure must contain decode-only wheels")
        components.append({key: value for key, value in wheel.items() if key != "license_metadata"})
    project = PROJECT["project"]
    wheel_filename = f"{project['name'].replace('-', '_')}-{project['version']}-py3-none-any.whl"
    overlay_filename = "partcrafter-overlay-win-amd64.zip"
    artifacts = {artifact["filename"]: artifact for artifact in local["artifacts"]}
    if set(artifacts) != {wheel_filename, overlay_filename}:
        raise ValueError("wrong maintainer artifact names")
    for filename, role, name in (
        (wheel_filename, "wheel", "dissect3d-partcrafter"),
        (overlay_filename, "overlay", "partcrafter-overlay"),
    ):
        artifact = artifacts[filename]
        if identify(archive_dir / filename) != artifact:
            raise ValueError(f"artifact bytes do not match the lock: {filename}")
        components.append({
            **artifact, "name": name, "version": project["version"], "role": role,
            "provider_id": "dissect3d", "source_uri": origin + "/" + filename,
            "license_id": f"local-{name}", "provenance": "maintainer source and local runtime lock",
        })

    runtime = json.loads((catalog / "runtime.json").read_bytes())
    runtime["interpreter"] = {field: base[field] for field in ("version", "sha256")}
    publisher = runtime_lock["publisher_transformer"]
    licenses = {wheel["name"]: wheel["license_metadata"] for wheel in wheels}
    runtime["rights"] = [
        {
            "id": component["license_id"],
            "component_ids": [component["name"]],
            "license": licenses.get(component["name"]) or "See pinned upstream component notices",
            "source": component["source_uri"],
            "notices": [],
            "access_prerequisites": [],
            "distribution": "unknown",
            "unresolved": ["Redistribution rights"],
        }
        for component in components
    ]
    # The publisher supplies this module separately. Its notice must also appear
    # on the model so users can review it from either preparation command.
    runtime["rights"].append({
        "id": publisher["license_id"],
        "component_ids": [publisher["name"]],
        "license": "PartCrafter repository MIT license; file carries the Tencent Hunyuan Community License Agreement",
        "source": publisher["source_uri"],
        "notices": ["Read the license and acceptable use policy embedded in the pinned publisher file."],
        "access_prerequisites": [LICENSE_NOTICE],
        "distribution": "unknown",
        "unresolved": ["Applicability of inherited terms, territorial scope, and redistribution rights"],
    })
    components.append(publisher)
    runtime["realization"].update(python_spec=base, components=components)
    runtime["dependencies"] = [
        {
            "id": component["name"],
            "version": component["version"],
            "build": component["filename"],
            "sha256": component["sha256"],
            "source": component["source_uri"],
            "rights_id": component["license_id"],
        }
        for component in components
    ]

    support = json.loads((catalog / "support.json").read_bytes())
    support["adapter"]["sha256"] = local["adapter_sha256"]
    support["code"]["executed_revision"] = "sha256:" + artifacts[overlay_filename]["sha256"]
    provenance = catalog.parent / "partcrafter_object/PROVENANCE.md"
    support["code"]["patches"] = [{"id": "object-adapter-modifications",
                                   "sha256": digest(text_file(provenance))}]
    members = [{field: file[field] for field in ("relative_path", "sha256", "byte_length")}
               for file in assets_lock["files"]]
    support["assets"] = [{
        "id": assets_lock["asset_id"], "kind": "weights", "source": assets_lock["source"],
        "revision": assets_lock["immutable_revision"], "sha256": digest(canonical(members)),
        "byte_length": sum(item["byte_length"] for item in members), "prerequisites": [],
        "rights_id": "partcrafter-object-assets", "provider_id": assets_lock["provider_id"],
        "immutable_revision": assets_lock["immutable_revision"],
        "access_prerequisite": assets_lock["access_prerequisite"], "files": members,
    }]
    support["rights"] = [
        {
            "id": "partcrafter-object-assets",
            "component_ids": [assets_lock["asset_id"]],
            "license": "PartCrafter model card (MIT); upstream TripoSG (MIT) and Meta DINOv2 (Apache-2.0)",
            "source": assets_lock["source"],
            "notices": [
                "PartCrafter, Copyright (c) 2025 Yuchen Lin (MIT).",
                "TripoSG, Copyright (c) 2025 VAST-AI-Research and contributors (MIT).",
                "Meta DINOv2, Copyright (c) Meta Platforms, Inc. and affiliates (Apache-2.0).",
            ],
            "access_prerequisites": [],
            "distribution": "unknown",
            "unresolved": ["Inherited weight terms", "Auxiliary encoder terms", "Redistribution rights"],
        },
        {
            "id": "partcrafter-object-code",
            "component_ids": [support["adapter"]["id"]],
            "license": "Dissect3D adapter (Apache-2.0); upstream PartCrafter/TripoSG (MIT) and Diffusers/MIDI-3D (Apache-2.0)",
            "source": support["code"]["upstream_repository"],
            "notices": ["See partcrafter_object/NOTICE, PROVENANCE.md, and dissect3d-notices/vc-redist.html."],
            "access_prerequisites": [LICENSE_NOTICE],
            "distribution": "unknown",
            "unresolved": [
                "Publisher transformer terms and territorial scope",
                "Inherited component notices",
                "Redistribution rights",
            ],
        },
    ]

    documents = []
    for filename, port in (("input", "input_schema"), ("parameters", "parameter_schema"),
                           ("output", "output_schema")):
        schema = json.loads((catalog / "schemas" / (filename + ".json")).read_bytes())
        data = canonical(schema)
        documents.append(("schema", schema["id"] + "@" + schema["version"], data))
        support["tasks"][0][port] = {"id": schema["id"], "version": schema["version"],
                                     "sha256": digest(data)}
    documents.extend([
        ("runtime", runtime["runtime_ref"], canonical(runtime)),
        ("support", support["support_ref"], canonical(support)),
    ])
    closure = output / "catalog"
    blobs = closure / "blobs/sha256"
    blobs.mkdir(parents=True, exist_ok=False)
    index = {"schema_version": "1.0", "required_features": [], "documents": [], "aliases": []}
    for kind, reference, data in sorted(documents):
        checksum = digest(data)
        (blobs / checksum).write_bytes(data)
        index["documents"].append({"kind": kind, "ref": reference, "sha256": checksum,
                                   "byte_length": len(data)})
    data = canonical(index)
    (closure / "index.json").write_bytes(data)
    pin = {"schema_version": "1.0", "required_features": [], "catalog_dir": "catalog",
           "index": {"sha256": digest(data), "byte_length": len(data)}}
    with (output / "catalog-pin.json").open("xb") as stream:
        stream.write(canonical(pin))
    return pin


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--msvcp140", type=Path, required=True)
    parser.add_argument("--vcomp140", type=Path, required=True)
    parser.add_argument("--redist-list", type=Path, required=True)
    parser.add_argument("--artifact-origin")
    args = parser.parse_args()
    source = PACKAGING.parent
    # runtime-lock.json pins the unmodified six modules from 67c0e94.
    host = PACKAGING / "bytes_only" / "dissect3d_adapter_host"
    closure = host_digest(host_members(host))
    if closure != CONFIG["host-closure-sha256"]:
        raise SystemExit(f"Shared host does not match the compatible sealed closure: {closure}")
    dlls = {"msvcp140.dll": args.msvcp140, "vcomp140.dll": args.vcomp140}
    for name, path in dlls.items():
        if path.name.lower() != name or not path.read_bytes().startswith(b"MZ"):
            raise SystemExit(f"Invalid native image for {name}")
    notices = {"vc-redist.html": args.redist_list.read_bytes()}
    args.output.mkdir(parents=True, exist_ok=False)
    wheel = write_wheel(args.output, source)
    overlay = write_overlay(
        args.output, source, host, {name: path.read_bytes() for name, path in dlls.items()},
        notices,
    )
    manifest = {
        "artifacts": [identify(wheel), identify(overlay)],
        "adapter_sha256": digest(text_file(source / "partcrafter_adapter.py")),
        "host_closure_sha256": closure,
        "redist_evidence": identify(args.redist_list),
        "app_local_crt": [identify(path) for path in dlls.values()],
    }
    with (args.output / "local-runtime-inputs.json").open("x", encoding="utf-8", newline="\n") as output:
        json.dump(manifest, output, indent=2, sort_keys=True)
        output.write("\n")
    if args.artifact_origin:
        runtime = json.loads((PACKAGING / "runtime-lock.json").read_bytes())
        if runtime["local_package"] != manifest:
            raise SystemExit("Rebuilt wheel and overlay do not match the checked runtime lock")
        assets = json.loads((PACKAGING / "assets-lock.json").read_bytes())
        origin = approved_origin(args.artifact_origin)
        verify_published_inputs(origin, manifest)
        assemble_catalog(args.output, source / "catalog", runtime, assets, args.output,
                         origin)


if __name__ == "__main__":
    main()
