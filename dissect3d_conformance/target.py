"""The selection under test, read from one controlled catalog package.

Every document is matched to the package index by exact SHA-256 and byte
length, the same rule the test-support engine host applies when it loads a
``--catalog-package``.
"""

import hashlib
import json
import re
from dataclasses import dataclass, field
from itertools import chain
from pathlib import Path

PACKAGE_DOCUMENTS_MAX = 64
PACKAGE_DOCUMENT_BYTES_MAX = 262_144
ADAPTER_SOURCE_BYTES_MAX = 1_048_576


class TargetError(ValueError):
    """The package does not declare the requested selection."""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def _read_bounded(path, limit):
    if not path.is_file():
        raise TargetError("package file is missing or is not regular")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise TargetError("package file exceeds its size limit")
    return data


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

    def verified_module_path(self):
        path = self.module_path
        try:
            source = _read_bounded(path, ADAPTER_SOURCE_BYTES_MAX)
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


def load_target(package_dir, support_ref, task_id, task_version, runtime_ref, variant):
    """Read a controlled package and find the requested exact selection."""
    package_dir = Path(package_dir).resolve()
    try:
        index = json.loads(_read_bounded(package_dir / "index.json", PACKAGE_DOCUMENT_BYTES_MAX))
        candidates = {}
        indexed = index["documents"]
        if not isinstance(indexed, list) or len(indexed) > PACKAGE_DOCUMENTS_MAX:
            raise TargetError("package index exceeds its document count limit")
        paths = (path for path in chain(package_dir.glob("*.json"),
                                        package_dir.glob("schemas/*.json"))
                 if path.name != "index.json")
        for count, path in enumerate(paths, 1):
            if count > PACKAGE_DOCUMENTS_MAX:
                raise TargetError("package exceeds its document count limit")
            data = _read_bounded(path, PACKAGE_DOCUMENT_BYTES_MAX)
            candidates.setdefault((sha256(data), len(data)), []).append(data)
        documents = []
        by_kind = {}
        for entry in indexed:
            matches = candidates.get((entry["sha256"], entry["byte_length"]), [])
            if len(matches) != 1:
                raise TargetError(f"indexed document {entry['ref']} has no unique file")
            document = json.loads(matches[0])
            if not isinstance(document, dict):
                raise TargetError(f"indexed document {entry['ref']} is not an object")
            documents.append((entry, document))
            by_kind.setdefault(entry["kind"], {})[entry["ref"]] = document
        support = by_kind.get("support", {}).get(support_ref)
        runtime = by_kind.get("runtime", {}).get(runtime_ref)
        if support is None or runtime is None:
            raise TargetError("package does not declare the support_ref and runtime_ref")
        binding = next((b for b in support.get("tasks", [])
                        if b.get("task") == {"id": task_id, "version": task_version}), None)
        variants = {v.get("id") for v in support.get("variants", [])}
        if binding is None or variant not in variants:
            raise TargetError("support definition does not declare the task and variant")
        schemas = {(d.get("id"), d.get("version")): d
                   for d in by_kind.get("schema", {}).values()}
    except TargetError:
        raise
    except (OSError, ValueError, AttributeError, KeyError, TypeError) as error:
        raise TargetError(f"package index is unreadable: {type(error).__name__}") from None
    return Target(package_dir, support_ref, task_id, task_version, runtime_ref, variant,
                  support, binding, runtime, schemas, documents)
