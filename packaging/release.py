"""Native staging, final file inventory and read-only promotion policy."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
REPO = "Dissect3D/dissect3D"
URL = f"https://github.com/{REPO}/releases"
WINDOWS = ["windows-10-22h2-x64", "windows-11-x64"]
HOSTS = ["windows-x86_64", "macos-arm64", "linux-x86_64"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique(items):
    obj = dict(items)
    require(len(obj) == len(items), "duplicate key")
    return obj


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def add_integration_notices(notices, documents):
    # Identify the exact separately acquired CRT in the installed notices.
    if any(doc.get("ref") in ("partcrafter.win-cuda@1.0", "partcrafter.object@1.0")
           for doc in documents):
        terms = ROOT / "adapters/partcrafter/packaging/terms"
        for name, source in (("NOTICE", "Notice"), ("THIRD_PARTY_NOTICES", "LICENSE-Tencent-Hunyuan.txt")):
            with (notices / name).open("ab") as stream:
                stream.write(b"\n\nPartCrafter integration only\n" + (terms / source).read_bytes())
        package = read(terms.parent / "runtime-lock.json")["local_package"]
        with (notices / "THIRD_PARTY_NOTICES").open("a", encoding="utf-8", newline="\n") as stream:
            stream.write("\nWindows overlay - Visual Studio redistribution list and DLL provenance (SHA-256)\n")
            for item in [package["redist_evidence"], *package["app_local_crt"]]:
                stream.write(f'{item["sha256"]}  {item["filename"]}\n')


def check_windows_imports(path):
    # Setup runs the engine before any optional model runtime is present.
    report = subprocess.check_output(["dumpbin.exe", "/nologo", "/dependents", path])
    imports = re.findall(rb"(?im)^\s*([\w.-]+\.dll)\s*$", report.lower())
    require(b"kernel32.dll" in imports, f"cannot verify Windows imports for {path}")
    for dll in imports:
        require(not dll.startswith((b"vcruntime", b"msvcp1", b"concrt", b"vcomp")),
                f"{path} requires {dll.decode()} on a clean host. Rebuild with +crt-static")


def stage(binary_dir, catalog, dest, host, version):
    require(host in HOSTS, "unsupported platform")
    dest.mkdir(parents=True)
    notices = dest / "notices"
    notices.mkdir()
    for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"):
        shutil.copyfile(ROOT / name, notices / name.removesuffix(".md"))
    pin = catalog / "catalog-pin.json"
    require(read(pin)["catalog_dir"] == "catalog", "unexpected catalog path")
    shutil.copyfile(pin, dest / pin.name)
    # Copy only the declared closure, never the input directory or cached models.
    index = catalog / "catalog/index.json"
    blobs = Path("catalog/blobs/sha256")
    (dest / blobs).mkdir(parents=True)
    shutil.copyfile(index, dest / "catalog/index.json")
    documents = read(index)["documents"]
    add_integration_notices(notices, documents)
    for doc in documents:
        key = doc["sha256"]
        require(re.fullmatch("[a-f0-9]{64}", key), "invalid catalog digest")
        shutil.copyfile(catalog / blobs / key, dest / blobs / key)
    win = host == HOSTS[0]
    names = ["dissect3d", "dissect3d-engine", "dissect3d-maintenance"]
    if not win:
        names.append("dissect3d-worker-guardian")
    for name in names:
        exe = name + (".exe" if win else "")
        path = shutil.copy2(binary_dir / exe, dest / exe)
        if win:
            check_windows_imports(path)
        actual = subprocess.check_output([path, "--version"], text=True).strip()
        require(actual == f"{name} {version}", f"wrong binary: {actual}")
    subprocess.run([dest / ("dissect3d-engine.exe" if win else "dissect3d-engine"),
                    "--verify-packaged-deployment"], check=True)


def compatible_previews(version, versions):
    require(isinstance(versions, list) and all(isinstance(item, str) for item in versions),
            "compatible preview versions must be an array of strings")
    if versions:
        require(re.fullmatch(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}", version),
                "only a stable release may authorize preview upgrades")
        pattern = re.escape(version) + r"-rc\.[1-9][0-9]*"
        require(len(versions) == len(set(versions)) and all(re.fullmatch(pattern, item) for item in versions),
                "expected distinct release candidates of the exact stable version")
    return ",".join(versions)


def write_unix_lifecycle(path, version, versions):
    source = (ROOT / "packaging/scripts/uninstall.sh").read_text(encoding="utf-8")
    placeholder = "@COMPATIBLE_PREVIEW_VERSIONS@"
    require(source.count(placeholder) == 1, "missing Unix preview allowlist placeholder")
    source = source.replace(placeholder, compatible_previews(version, versions.split(",") if versions else []))
    path.write_text(source, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def artifacts(version, hosts):
    require(re.fullmatch(r"(0|[1-9]\d*)(\.(0|[1-9]\d*)){2}(-rc\.[1-9]\d*)?", version, re.ASCII),
            "expected release or release candidate version")
    require(hosts and set(hosts) <= set(HOSTS), "unsupported platform")
    names = [f"Dissect3DSetup-{version}-x86_64.exe", f"dissect3d-{version}-macos-arm64.pkg",
             f"dissect3d-{version}-linux-x86_64.tar.gz"]
    return {host: name for host, name in zip(HOSTS, names) if host in hosts}


def manifest(root, version, hosts):
    tag = f"v{version}"
    entries = {}
    for host, name in artifacts(version, hosts).items():
        kind = "archive" if host == HOSTS[2] else "installer"
        entries[host] = {kind: {"url": f"{URL}/download/{tag}/{name}", "sha256": digest(root / name)}}
    return {"manifest_version": "1.0", "channel": "preview" if "-" in version else "stable",
            "version": version, "release_notes_url": f"{URL}/tag/{tag}", "artifacts": entries}


def asset_names(version, hosts):
    names = set(artifacts(version, hosts).values()) | {"sbom.cdx.json", "release-manifest.json"}
    if HOSTS[0] in hosts:
        names.add("install.ps1")
    if set(hosts) & set(HOSTS[1:]):
        names.add("install.sh")
    return names


def inventory(root, version, hosts):
    names = asset_names(version, hosts)
    sbom = read(root / "sbom.cdx.json")
    require(sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] in ("1.5", "1.6")
            and sbom["components"], "missing CycloneDX inventory")
    require(read(root / "release-manifest.json") == manifest(root, version, hosts), "wrong manifest")
    require(all(p.is_file() and not p.is_symlink() and p.stat().st_size for p in root.iterdir()),
            "invalid release entry")
    require({p.name for p in root.iterdir()} - {"SHA256SUMS"} == names, "unexpected asset set")
    return "".join(f"{digest(root / name)}  {name}\n" for name in sorted(names))


def assemble(root, version, hosts):
    for script, needed in [("install.ps1", HOSTS[0] in hosts), ("install.sh", set(hosts) & set(HOSTS[1:]))]:
        if needed:
            source = (ROOT / "packaging/scripts" / script).read_text(encoding="utf-8")
            if script == "install.ps1":
                signer = os.environ["WINDOWS_SIGNER_SHA256"]
                require(re.fullmatch("[a-fA-F0-9]{64}", signer) and "@WINDOWS_SIGNER_SHA256@" in source,
                        "missing Windows certificate pin")
                source = source.replace("@WINDOWS_SIGNER_SHA256@", signer.lower())
                builds = os.environ["WINDOWS_ALLOWED_BUILDS"]
                require(re.fullmatch("[0-9]{5}(,[0-9]{5})*", builds) and "@WINDOWS_ALLOWED_BUILDS@" in source,
                        "missing Windows builds")
                source = source.replace("@WINDOWS_ALLOWED_BUILDS@", builds)
            elif HOSTS[1] in hosts:
                team = os.environ["MACOS_SIGNER_TEAM_ID"]
                require(re.fullmatch("[A-Z0-9]{10}", team) and "@MACOS_SIGNER_TEAM_ID@" in source,
                        "missing Apple Team ID")
                source = source.replace("@MACOS_SIGNER_TEAM_ID@", team)
            (root / script).write_text(source, encoding="utf-8", newline="\n")
    (root / "release-manifest.json").write_text(json.dumps(manifest(root, version, hosts), indent=2) + "\n",
                                                encoding="utf-8", newline="\n")
    (root / "SHA256SUMS").write_text(inventory(root, version, hosts), encoding="ascii", newline="\n")


def eligible(approved, candidate):
    # Approval comes from an independent protected job. A draft cannot name its own targets.
    if json.dumps(approved, sort_keys=True) != json.dumps(candidate, sort_keys=True):
        return []
    targets = approved["targets"]
    if not targets or targets != [t for t in WINDOWS + HOSTS[1:] if t in targets]:
        return []
    if not all(approved[k] is True for k in ("rights_verified", "shared_store_passed")):
        return []
    if (approved["isolation"] not in ("verified", "linux-only")
            or type(approved["release_id"]) is not int or approved["release_id"] < 1):
        return []
    for field, size in (("revision", 40), ("evidence_sha256", 64)):
        if not re.fullmatch(f"[0-9a-f]{{{size}}}", approved[field]) or approved[field] == "0" * size:
            return []
    assets = approved["assets"]
    if not assets or len({str(a["id"]) for a in assets.values()}) != len(assets):
        return []
    for item in assets.values():
        if (type(item["id"]) is not int or item["id"] < 1
                or not re.fullmatch("[0-9a-f]{64}", item["sha256"]) or item["sha256"] == "0"*64):
            return []
    if HOSTS[2] in targets and (approved["isolation"] == "linux-only" or approved["native_ubuntu_verified"] is not True):
        return []
    if set(WINDOWS) & set(targets):
        if approved["os_build_verified"] is not True or approved["omitted_routes_blocked"] is not True:
            return []
        setup = [a["sha256"] for name, a in assets.items() if name.startswith("Dissect3DSetup-") and name.endswith(".exe")]
        if len(setup) != 1:
            return []
        for target, field in zip(WINDOWS, ("windows_10_sha256", "windows_11_sha256")):
            if target in targets and approved[field] != setup[0]:
                return []
    return targets


if __name__ == "__main__":
    if sys.argv[1] == "stage":
        stage(*map(Path, sys.argv[2:5]), *sys.argv[5:])
    elif sys.argv[1] == "compatible-previews":
        version = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
        packet = json.loads(os.environ["REVIEW"], object_pairs_hook=unique)
        print("compatible_previews=" + compatible_previews(version, packet.get("compatible_preview_versions", [])))
    elif sys.argv[1] == "unix-lifecycle":
        write_unix_lifecycle(Path(sys.argv[2]), sys.argv[3], os.environ.get("COMPATIBLE_PREVIEW_VERSIONS", ""))
    elif sys.argv[1] == "assemble":
        assemble(Path(sys.argv[2]), sys.argv[3], sys.argv[4:])
    else:
        sys.exit("expected stage, compatible-previews, unix-lifecycle or assemble")
