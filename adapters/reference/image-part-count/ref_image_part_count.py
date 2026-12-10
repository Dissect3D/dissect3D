"""CPU reference adapter for the image_part_count task shape.

Test-only and not production support. It emits deterministic tetrahedra
instead of inferring geometry, so the engine's part-set path can be
exercised without model weights. DISSECT3D_TEST_ADAPTER_FAULT selects
deterministic faults for outside-in and conformance checks.
"""

import hashlib
import json
import os
import socket
import time

from dissect3d_adapter_host.context import OfflineDependencyMissingError

IDENTITY = [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0]
UNKNOWN = {"axes": "unknown", "handedness": "unknown", "units": "unknown",
           "scale_assumption": "unknown"}


def tetrahedron(offset):
    x = float(offset)
    return (f"v {x} 0.0 0.0\nv {x + 1.0} 0.0 0.0\nv {x} 1.0 0.0\nv {x} 0.0 1.0\n"
            "f 1 2 3\nf 1 2 4\nf 2 3 4\nf 1 3 4\n").encode("ascii")


def write_part(staging, name, data):
    with (staging / name).open("xb") as output:
        output.write(data)
    return {"relative_name": name, "byte_length": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def common_fault(fault, context):
    if fault == "outbound_network_connect":
        socket.create_connection(("127.0.0.1", 9), timeout=1).close()
    elif fault == "offline_dependency_missing":
        raise OfflineDependencyMissingError("reference fault: local weights are not prepared")
    elif fault == "undeclared_cpu_fallback":
        context.record_fallback("reference.undeclared_op", "reference fault")
    elif fault == "cancel_wait":
        while not context.is_canceled():
            time.sleep(0.02)
        return True
    return False


class Adapter:
    def describe(self):
        return {"adapter_id": "ref.image-part-count.adapter", "adapter_revision": "1.0",
                "features": ["cooperative_cancel"], "interface_version": "1.0"}

    def validate(self, request, context):
        return []

    def load(self, resolution, resources, context):
        return {"loaded": True}

    def execute(self, attempt, context):
        fault = os.environ.get("DISSECT3D_TEST_ADAPTER_FAULT", "")
        params = attempt["effective_parameters"]
        context.read_input("image")
        context.report_progress("generate", 0.5)
        if common_fault(fault, context):
            return None
        count = int(params["num_parts"])
        emitted = count - 1 if fault == "missing_part" else count
        parts, files = [], []
        for index in range(emitted):
            name = f"part_{index}.obj"
            data = tetrahedron(index * 2)
            if index == 0 and fault == "placeholder_single_vertex":
                data = b"v 0.0 0.0 0.0\n"
            if index == 0 and fault == "zero_area_triangle":
                data = b"v 0.0 0.0 0.0\nv 1.0 0.0 0.0\nv 2.0 0.0 0.0\nf 1 2 3\n"
            failed = index == 0 and fault == "worker_failed_part"
            files.append(write_part(context.staging_dir, name, data))
            parts.append({"component_id": f"part_{index}", "part_index": index,
                          "filename": name, "format": "obj", "role": "part_mesh",
                          "status": "failed" if failed else "valid",
                          "failure_reason": "reference fault" if failed else None,
                          "parent_id": None, "local_transform": list(IDENTITY)})
        description = {
            "description_version": "1.0", "task_shape": "image_part_count", "parts": parts,
            "normalization_transform": list(IDENTITY),
            "inverse_normalization_transform": list(IDENTITY),
            "coordinates": dict(UNKNOWN), "materials": {"status": "none", "filenames": []},
            "provenance_notes": {
                "preprocessing_path": params.get("image_preparation", "none"),
                "effective_seed": 0, "declared_cpu_fallbacks": [], "transformations": [],
                "reproducibility_limits": ["cpu reference adapter; geometry is synthetic"]},
        }
        json.dumps(description, allow_nan=False)
        return {"description": description, "files": files}

    def release(self, context):
        return {"released": True}
