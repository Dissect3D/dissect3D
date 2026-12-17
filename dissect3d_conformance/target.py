"""The selection under test, read from one controlled catalog package.

Every document is matched to the package index by exact SHA-256 and byte
length, the same rule the test-support engine host applies when it loads a
``--catalog-package``.
"""

import hashlib
import os
import re
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path

from dissect3d_adapter_host.protocol import decode

PACKAGE_DOCUMENTS_MAX = 64
PACKAGE_DOCUMENT_BYTES_MAX = 262_144
PACKAGE_SCANNED_ENTRIES_MAX = 256
PACKAGE_BYTES_MAX = (PACKAGE_DOCUMENTS_MAX + 1) * PACKAGE_DOCUMENT_BYTES_MAX
ADAPTER_SOURCE_BYTES_MAX = 1_048_576


class TargetError(ValueError):
    """The package does not declare the requested selection."""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _check_time(deadline):
    if time.monotonic() >= deadline:
        raise TargetError("package verification deadline expired")


def _regular(info, mode):
    return mode(info.st_mode) and not (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def _open_regular(path, limit, deadline):
    _check_time(deadline)
    entry = path.lstat()
    if not _regular(entry, stat.S_ISREG):
        raise TargetError("package file is missing or is not regular")
    if entry.st_size > limit:
        raise TargetError("package file exceeds its size limit")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    stream = os.fdopen(os.open(path, flags), "rb")
    try:
        opened = os.fstat(stream.fileno())
        if (not _regular(opened, stat.S_ISREG)
                or (opened.st_dev, opened.st_ino) != (entry.st_dev, entry.st_ino)):
            raise TargetError("package file changed while opening")
        return stream
    except BaseException:
        stream.close()
        raise


def _read_bounded(path, limit, deadline):
    with _open_regular(path, limit, deadline) as stream:
        data = bytearray()
        while len(data) <= limit:
            _check_time(deadline)
            chunk = stream.read(min(65_536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
    _check_time(deadline)
    if len(data) > limit:
        raise TargetError("package file exceeds its size limit")
    return bytes(data)


def _documents(root, deadline):
    scans = 0
    for folder in (root, root / "schemas"):
        try:
            directory = folder.lstat()
        except FileNotFoundError:
            if folder != root:
                continue
            raise
        if not _regular(directory, stat.S_ISDIR):
            raise TargetError("package document directory is not a real directory")
        with os.scandir(folder) as entries:
            for entry in entries:
                _check_time(deadline)
                scans += 1
                if scans > PACKAGE_SCANNED_ENTRIES_MAX:
                    raise TargetError("package exceeds its enumeration limit")
                if entry.name.endswith(".json") and entry.name != "index.json":
                    yield Path(entry.path)


@dataclass
class Target:
    package_dir: Path
    support_ref: str
    task_id: str
    task_version: str
    runtime_ref: str
    variant: str
    support: dict = field(repr=False)
    binding: dict = field(repr=False)
    runtime: dict = field(repr=False)
    schemas: dict = field(repr=False)
    documents: list = field(repr=False)

    @property
    def task_shape(self):
        return self.binding.get("task_shape")

    @property
    def input_schema(self):
        return self.schema_body("input_schema")

    @property
    def parameter_schema(self):
        return self.schema_body("parameter_schema")

    @property
    def output_policy(self):
        properties = self.schema_body("output_schema")["properties"]
        return next(iter(properties.values()))["x-output-policy"]

    @property
    def module(self):
        return self.support["adapter"]["entrypoint"]["module"]

    @property
    def module_path(self):
        name = self.module
        if len(name) > 128 or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*", name,
                                                flags=re.ASCII):
            raise TargetError("adapter entrypoint is not a dotted Python module name")
        path = self.package_dir.joinpath(*name.split(".")).with_suffix(".py")
        try:
            if not path.resolve(strict=True).is_relative_to(self.package_dir.resolve(strict=True)):
                raise TargetError("adapter module is outside the selected package")
        except OSError as error:
            raise TargetError("adapter module is missing") from error
        return path

    @property
    def adapter_sha256(self):
        return self.support["adapter"]["sha256"]

    def verified_module_path(self, deadline=None):
        path = self.module_path
        try:
            source = _read_bounded(path, ADAPTER_SOURCE_BYTES_MAX,
                                   time.monotonic() + 5 if deadline is None else deadline)
        except OSError as error:
            raise TargetError("adapter module could not be read") from error
        if sha256(source) != self.adapter_sha256:
            raise TargetError("adapter module does not match adapter.sha256")
        return path

    @property
    def adapter_class(self):
        return self.support["adapter"]["entrypoint"]["class"]

    @property
    def task(self):
        return f"{self.task_id}@{self.task_version}"

    def schema_document(self, key):
        reference = self.binding[key]
        return self.schemas.get((reference["id"], reference["version"]))

    def schema_body(self, key):
        return self.schema_document(key)["schema"]

    def default_parameters(self):
        properties = self.parameter_schema.get("properties", {})
        return {name: spec["default"] for name, spec in properties.items() if "default" in spec}

    def conformance_evidence(self):
        """Evidence records naming a kit version for this runtime."""
        return [item for item in self.support.get("evidence", [])
                if "conformance_kit_version" in item
                and item.get("runtime_ref") == self.runtime_ref]

    def summary(self):
        return {"support_ref": self.support_ref, "task": self.task,
                "runtime_ref": self.runtime_ref, "variant": self.variant}


def load_target(package_dir, support_ref, task_id, task_version, runtime_ref, variant, deadline=None):
    """Read a controlled package and find the requested exact selection."""
    deadline = time.monotonic() + 5 if deadline is None else deadline
    try:
        package_dir = Path(package_dir).resolve(strict=True)
        index_bytes = _read_bounded(package_dir / "index.json", PACKAGE_DOCUMENT_BYTES_MAX, deadline)
        index = decode(index_bytes)
        remaining = PACKAGE_BYTES_MAX - len(index_bytes)
        candidates = {}
        indexed = index["documents"]
        if not isinstance(indexed, list) or len(indexed) > PACKAGE_DOCUMENTS_MAX:
            raise TargetError("package index exceeds its document count limit")
        for count, path in enumerate(_documents(package_dir, deadline), 1):
            if count > PACKAGE_DOCUMENTS_MAX:
                raise TargetError("package exceeds its document count limit")
            data = _read_bounded(path, min(remaining, PACKAGE_DOCUMENT_BYTES_MAX), deadline)
            remaining -= len(data)
            candidates.setdefault((sha256(data), len(data)), []).append(data)
        documents = []
        by_kind = {}
        for entry in indexed:
            _check_time(deadline)
            if (not isinstance(entry, dict) or type(entry.get("byte_length")) is not int
                    or not 1 <= entry["byte_length"] <= PACKAGE_DOCUMENT_BYTES_MAX
                    or not isinstance(entry.get("sha256"), str)
                    or not re.fullmatch("[0-9a-f]{64}", entry["sha256"])
                    or not isinstance(entry.get("kind"), str) or not isinstance(entry.get("ref"), str)):
                raise TargetError("package index contains an invalid document identity")
            matches = candidates.get((entry["sha256"], entry["byte_length"]), [])
            if len(matches) != 1:
                raise TargetError("indexed document has no unique file")
            document = decode(matches[0])
            if not isinstance(document, dict):
                raise TargetError("indexed document is not an object")
            documents.append((entry, document))
            by_kind.setdefault(entry["kind"], {})[entry["ref"]] = document
        return _select(package_dir, support_ref, task_id, task_version, runtime_ref, variant,
                       documents, by_kind)
    except TargetError:
        raise
    except (OSError, ValueError, AttributeError, KeyError, TypeError, RecursionError) as error:
        raise TargetError(f"package index is unreadable: {type(error).__name__}") from None


def _select(package_dir, support_ref, task_id, task_version, runtime_ref, variant,
            documents, by_kind):
    support = by_kind.get("support", {}).get(support_ref)
    runtime = by_kind.get("runtime", {}).get(runtime_ref)
    if support is None or runtime is None:
        raise TargetError("package does not declare the support_ref and runtime_ref")
    binding = next((b for b in support.get("tasks", [])
                    if b.get("task") == {"id": task_id, "version": task_version}), None)
    variants = {v.get("id") for v in support.get("variants", [])}
    if binding is None or variant not in variants:
        raise TargetError("support definition does not declare the task and variant")
    schemas = {(d.get("id"), d.get("version")): d for d in by_kind.get("schema", {}).values()}
    return Target(package_dir, support_ref, task_id, task_version, runtime_ref, variant,
                  support, binding, runtime, schemas, documents)


def confined_path(root, relative):
    """Confine file members and refuse native path aliases or reparse points."""
    if not isinstance(relative, str):
        raise TargetError("invalid package path")
    parts = relative.split("/")
    if any(not part or part in {".", ".."} or part.endswith((".", " "))
           or any(char in '\\:"<>|?*' or ord(char) < 32 for char in part)
           or part.split(".")[0].upper() in {"CON", "PRN", "AUX", "NUL",
               *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
           for part in parts):
        raise TargetError("invalid package path")
    current = root
    for part in parts[:-1]:
        current /= part
        if not _regular(current.lstat(), stat.S_ISDIR):
            raise TargetError("package path uses a non-directory member")
    return current / parts[-1]


@dataclass(frozen=True)
class InstalledCatalog:
    target: Target
    revision: str
    files: dict = field(repr=False)
    document_digests: dict = field(repr=False)


def _catalog_name(value):
    return (isinstance(value, str) and value not in {".", ".."}
            and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value) is not None)


def _catalog_ref(value, schema):
    if not isinstance(value, str) or value.count("@") != 1:
        return False
    name, revision = value.split("@")
    if not (_catalog_name(name) and _catalog_name(revision)):
        return False
    if not schema:
        return True
    version = re.fullmatch(r"(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})", revision)
    return version is not None and all(int(part) <= 65535 for part in version.groups())


def load_installed_catalog(engine, catalog_pin, support_ref, task_id, task_version,
                           runtime_ref, variant, deadline):
    """Load the actual pinned content-addressed closure beside the ordinary engine."""
    engine = Path(os.path.abspath(engine))
    directory = engine.parent
    if Path(os.path.abspath(catalog_pin)) != directory / "catalog-pin.json":
        raise TargetError("catalog pin must be adjacent to the ordinary engine")
    try:
        pin_bytes = _read_bounded(directory / "catalog-pin.json", 16_384, deadline)
        pin = decode(pin_bytes)
        required = {"schema_version", "required_features", "catalog_dir", "index"}
        if (not isinstance(pin, dict) or not required <= pin.keys()
                or pin.keys() - required - {"sequence", "feed_provenance", "signature"}
                or pin["schema_version"] != "1.0" or pin["required_features"] != []
                or not isinstance(pin["catalog_dir"], str)
                or pin.get("feed_provenance") is not None or pin.get("signature") is not None):
            raise TargetError("unsupported installed catalog pin")
        seq = pin.get("sequence")
        if seq is not None and (type(seq) is not int or not 0 <= seq < 1 << 53):
            raise TargetError("invalid catalog sequence")
        index_name = f'{pin["catalog_dir"]}/index.json'
        index_pin = pin["index"]
        limit = 8_388_608
        if not isinstance(index_pin, dict) or index_pin.keys() != {"sha256", "byte_length"}:
            raise TargetError("invalid installed catalog index pin")
        files = {"catalog-pin.json": pin_bytes}
        pins = {}

        def checked(name, entry, maximum):
            count, digest = entry["byte_length"], entry["sha256"]
            if (type(count) is not int or not 0 < count <= maximum
                    or not isinstance(digest, str) or re.fullmatch("[0-9a-f]{64}", digest) is None):
                raise TargetError("invalid catalog content bound or digest")
            data = files.get(name)
            if data is None:
                data = _read_bounded(confined_path(directory, name), count, deadline)
                if len(data) != count or sha256(data) != digest:
                    raise TargetError("installed catalog bytes do not match their pin")
                files[name] = data
                pins[name] = (count, digest)
            elif pins.get(name) != (count, digest):
                raise TargetError("installed catalog bytes do not match their pin")
            return data

        data = checked(index_name, index_pin, limit)
        index = decode(data)
        if (not isinstance(index, dict) or index.keys() != {"schema_version", "required_features", "documents", "aliases"}
                or index["schema_version"] != "1.0" or index["required_features"] != []
                or not isinstance(index["documents"], list) or len(index["documents"]) > 1024
                or not isinstance(index["aliases"], list) or len(index["aliases"]) > 1024):
            raise TargetError("unsupported installed catalog index")
        remaining = limit - len(data)
        digests = {}
        for entry in index["documents"]:
            if (not isinstance(entry, dict) or entry.keys() != {"kind", "ref", "byte_length", "sha256"}
                    or entry["kind"] not in {"support", "runtime", "schema", "evidence_attachment"}
                    or not _catalog_ref(entry["ref"], entry["kind"] == "schema")
                    or type(entry["byte_length"]) is not int or not 0 < entry["byte_length"] <= remaining
                    or not isinstance(entry["sha256"], str) or re.fullmatch("[0-9a-f]{64}", entry["sha256"]) is None):
                raise TargetError("invalid installed catalog document entry")
            identity = (entry["kind"], entry["ref"])
            if identity in digests:
                raise TargetError("duplicate installed catalog identity")
            digests[identity] = entry["sha256"]
            remaining -= entry["byte_length"]
        documents, by_kind, decoded = [], {}, {}
        for entry in index["documents"]:
            digest = entry["sha256"]
            name = f'{pin["catalog_dir"]}/blobs/sha256/{digest}'
            data = checked(name, entry, limit)
            if digest not in decoded:
                decoded[digest] = decode(data)
            document = decoded[digest]
            if not isinstance(document, dict):
                raise TargetError("installed document must be an object")
            if entry["kind"] in {"support", "runtime"} and document.get("test_only", False) is not False:
                raise TargetError("test-only declaration in ordinary qualification catalog")
            documents.append((entry, document))
            by_kind.setdefault(entry["kind"], {})[entry["ref"]] = document
        aliases = {}
        for alias in index["aliases"]:
            if (not isinstance(alias, dict) or alias.keys() != {"kind", "name", "target"}
                    or alias["kind"] not in {"model", "runtime"}
                    or not _catalog_name(alias["name"])
                    or alias["name"].startswith(("mdl_", "rtp_", "tsk_"))):
                raise TargetError("invalid installed catalog alias")
            key = (alias["kind"], alias["name"])
            target_kind = "support" if alias["kind"] == "model" else "runtime"
            if key in aliases or (target_kind, alias["target"]) not in digests:
                raise TargetError("unresolved or duplicate installed catalog alias")
            aliases[key] = alias["target"]
        rows = [f"D\t{kind}\t{reference}\t{digest}\n" for (kind, reference), digest in digests.items()]
        alias_rows = [f"A\t{kind}\t{name}\t{reference}\n" for (kind, name), reference in aliases.items()]
        revision = sha256(("dissect3d-catalog-v1\n" + "".join(sorted(rows) + sorted(alias_rows))).encode())
        target = _select(directory, support_ref, task_id, task_version, runtime_ref, variant, documents, by_kind)
        return InstalledCatalog(target, revision, files, digests)
    except TargetError:
        raise
    except (OSError, ValueError, AttributeError, KeyError, TypeError, RecursionError) as error:
        raise TargetError(f"installed catalog is unreadable: {type(error).__name__}") from None
