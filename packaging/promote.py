"""Verify a protected qualification decision against the actual GitHub draft."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

from release import HOSTS, REPO, WINDOWS, asset_names, digest, eligible, inventory, require, unique


def api(endpoint):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{REPO}/{endpoint}"]),
                      object_pairs_hook=unique)


def inspect_draft(approved, tag):
    draft = api(f"releases/{approved['release_id']}")
    require(draft["id"] == approved["release_id"] and draft["draft"] and draft["tag_name"] == tag
            and draft["prerelease"] == ("-" in tag),
            "wrong release or channel")
    require(api(f"commits/{tag}")["sha"] == approved["revision"], "tag moved")
    assets = {a["name"]: {"id": a["id"], "sha256": a["digest"].removeprefix("sha256:")}
              for a in draft["assets"] if a["state"] == "uploaded"}
    require(len(assets) == len(draft["assets"]) and assets == approved["assets"], "asset set changed")
    return assets


def main():
    env = os.environ
    approved = json.loads(env["APPROVED_PACKET"], object_pairs_hook=unique)
    revision = env["GITHUB_SHA"]
    release_id = env["DRAFT_ID"]
    require(env["GITHUB_REPOSITORY"] == REPO and release_id.isdecimal()
            and approved["release_id"] == int(release_id) and approved["revision"] == revision,
            "unexpected draft or workflow revision")
    version = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    tag = "v" + version
    require(env["GITHUB_REF"] == "refs/tags/" + tag, "dispatch from the approved tag")
    # The protected environment independently supplies reviewed host evidence.
    raw = env["VERIFIED_EVIDENCE"].encode("utf-8")
    checksum = hashlib.sha256(raw).hexdigest()
    require(checksum == env["EXPECTED_EVIDENCE_SHA256"] == approved["evidence_sha256"],
            "wrong qualification evidence")
    candidate = json.loads(raw, object_pairs_hook=unique)
    require(candidate["assets"] == inspect_draft(approved, tag), "wrong qualification assets")
    candidate["evidence_sha256"] = checksum
    targets = eligible(approved, candidate)
    require(targets and candidate["publishers_verified"] is True and candidate["provenance_verified"] is True
            and candidate["scans_passed"] is True and candidate["origins_verified"] is True
            and candidate["consumer_workflows_verified"] is True
            and candidate["clean_hosts_verified"] is True,
            "not qualified")
    hosts = [host for host in HOSTS[1:] if host in targets]
    if set(WINDOWS) & set(targets):
        require(set(WINDOWS) <= set(targets), "single Windows route unavailable")
        hosts.append(HOSTS[0])
    require(set(candidate["assets"]) == asset_names(version, hosts) | {"SHA256SUMS"},
            "unexpected draft asset names")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, entry in candidate["assets"].items():
            path = root / name
            with path.open("xb") as out:
                subprocess.run(["gh", "api", "-H", "Accept: application/octet-stream",
                                f"repos/{REPO}/releases/assets/{int(entry['id'])}"], stdout=out, check=True)
            require(digest(path) == entry["sha256"], "download mismatch")
            subprocess.run(["gh", "attestation", "verify", str(path), "--repo", REPO,
                            "--signer-workflow", f"{REPO}/.github/workflows/release.yml",
                            "--source-digest", revision, "--source-ref", "refs/tags/" + tag], check=True)
        require((root / "SHA256SUMS").read_bytes() == inventory(root, version, hosts).encode("ascii"),
                "checksum inventory mismatch")
    inspect_draft(approved, tag)
    if env["DRY_RUN"] == "false":
        subprocess.run(["gh", "api", "--method", "PATCH", f"repos/{REPO}/releases/{release_id}",
                        "-F", "draft=false"], check=True)
    else:
        print("Draft verified. No publication requested.")


if __name__ == "__main__":
    main()
