"""Fail before signing unless the protected review binds this tag and catalog."""
import json
import os
from pathlib import Path
import sys
import tomllib

from release import HOSTS, REPO, ROOT, artifacts, digest, read, require, unique


def check_rights(host, doc, rights):
    # PartCrafter declarations can reference upstream components with unresolved rights.
    # The runtime review separately checks packages hosted by Dissect3D.
    separate = host == HOSTS[0] and (doc["kind"], doc["ref"]) in {
        ("runtime", "partcrafter.win-cuda@1.0"),
        ("support", "partcrafter.object@1.0"),
    }
    require(rights and all(
        (r["distribution"] == "allowed" and not r["unresolved"])
        or (separate and r["distribution"] == "unknown")
        for r in rights
    ), "unresolved distribution rights")


def check_partcrafter_notice(rights):
    sys.path.insert(0, str(ROOT / "adapters/partcrafter/packaging"))
    from build_bundle import LICENSE_NOTICE
    notices = [text for right in rights for text in right.get("access_prerequisites", [])
               if text.startswith("Accept license: ")]
    require(notices == [LICENSE_NOTICE], "missing or outdated PartCrafter license notice")


def check_partcrafter_components(declaration, lock, origin):
    components = declaration["realization"]["components"]
    publisher = lock["publisher_transformer"]
    matches = [component for component in components if component["name"] == publisher["name"]]
    require(matches == [publisher], "wrong publisher transformer pin")

    for item in lock["local_package"]["artifacts"]:
        uri = origin + "/" + item["filename"]
        matches = [component for component in components if component.get("source_uri") == uri]
        require(len(matches) == 1 and all(matches[0].get(key) == value for key, value in item.items()),
                "wrong maintainer package pin")

    for component in components:
        source = component.get("source_uri", "")
        if component.get("provider_id") == "dissect3d" or source.startswith(origin + "/"):
            rights = [right for right in declaration["rights"] if right["id"] == component["license_id"]]
            require(len(rights) == 1 and component["name"] in rights[0]["component_ids"]
                    and rights[0]["distribution"] == "allowed" and not rights[0]["unresolved"],
                    "unresolved maintainer package distribution rights")


def check_upgrade_catalog(index, prior):
    # Store v5 needs the original declarations to prove ownership during removal.
    # The public ID includes the declaration digest, even when the ref is unchanged.
    require(isinstance(prior, list), "missing prior model and runtime declarations")
    current = {(doc["kind"], doc["ref"], doc["sha256"]) for doc in index["documents"]
               if doc["kind"] in ("support", "runtime")}
    for doc in prior:
        require((doc["kind"], doc["ref"], doc["sha256"]) in current,
                "upgrade drops a declaration required for managed removal")


def review(env):
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    packet = json.loads(env["REVIEW"], object_pairs_hook=unique)
    require(env["GITHUB_REPOSITORY"] == REPO and env["GITHUB_REF"] == "refs/tags/v" + version
            and env["GITHUB_SHA"] == packet["revision"], "release revision mismatch")
    require(all(packet[key] is True for key in ("rights_verified", "origins_verified", "scans_passed")),
            "missing independent review")
    hosts = list(packet["catalogs"])
    artifacts(version, hosts)
    for host in hosts:
        directory = ROOT / "packaging/catalogs" / host
        pin = directory / "catalog-pin.json"
        require(digest(pin) == packet["catalogs"][host], "unapproved catalog")
        index_path = directory / "catalog/index.json"
        require(digest(index_path) == read(pin)["index"]["sha256"], "catalog index mismatch")
        index = read(index_path)
        check_upgrade_catalog(index, packet["prior_declarations"].get(host))
        for doc in index["documents"]:
            if doc["kind"] not in ("support", "runtime"):
                continue
            require(len(doc["sha256"]) == 64 and all(c in "0123456789abcdef" for c in doc["sha256"]),
                    "invalid document path")
            blob = directory / "catalog/blobs/sha256" / doc["sha256"]
            require(digest(blob) == doc["sha256"], "catalog declaration mismatch")
            declaration = read(blob)
            require(declaration.get("release_stage", "released") == "released"
                    and not declaration.get("test_only"), "development or test profile")
            check_rights(host, doc, declaration["rights"])
            if doc["ref"] in ("partcrafter.win-cuda@1.0", "partcrafter.object@1.0"):
                check_partcrafter_notice(declaration["rights"])
            if doc["kind"] == "runtime" and "partcrafter" in doc["ref"].lower():
                sys.path.insert(0, str(ROOT / "adapters/partcrafter/packaging"))
                from build_bundle import approved_origin, verify_published_inputs
                lock = read(ROOT / "adapters/partcrafter/packaging/runtime-lock.json")
                origin = approved_origin(packet["partcrafter_origin"])
                check_partcrafter_components(declaration, lock, origin)
                verify_published_inputs(origin, lock["local_package"])
    print(f"version={version}")
    print("hosts=" + json.dumps(hosts))


if __name__ == "__main__":
    review(os.environ)
