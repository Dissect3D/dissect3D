"""CPU reference adapter for the image_part_mask task shape.

Test-only and not production support. It reads the image and the aligned
part mask, then emits two deterministic tetrahedra. Geometry is synthetic.
"""

import hashlib
import os
import socket
import time

IDENTITY = [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0]
PARTS = 2

DEGENERATE = {
    "placeholder_single_vertex": b"v 0.0 0.0 0.0\n",
    "zero_area_triangle": b"v 0.0 0.0 0.0\nv 1.0 0.0 0.0\nv 2.0 0.0 0.0\nf 1 2 3\n",
}


def tetrahedron(offset):
    x = float(offset)
    return (f"v {x} 0.0 0.0\nv {x + 1.0} 0.0 0.0\nv {x} 1.0 0.0\nv {x} 0.0 1.0\n"
            "f 1 2 3\nf 1 2 4\nf 2 3 4\nf 1 3 4\n").encode("ascii")


class Adapter:
    def describe(self):
        return {"adapter_id": "ref.image-part-mask.adapter", "adapter_revision": "1.0",
                "features": ["cooperative_cancel"], "interface_version": "1.0"}

    def validate(self, request, context):
        return []

    def load(self, resolution, resources, context):
        return {"loaded": True}

    def execute(self, attempt, context):
        fault = os.environ.get("DISSECT3D_TEST_ADAPTER_FAULT", "")
        context.read_input("image")
        context.read_input("part_mask")
        context.report_progress("generate", 0.5)
        if fault == "outbound_network_connect":
            socket.create_connection(("127.0.0.1", 9), timeout=1).close()
        elif fault == "undeclared_cpu_fallback":
            context.record_fallback("reference.undeclared_op", "reference fault")
        elif fault == "cancel_wait":
            while not context.is_canceled():
                time.sleep(0.02)
            return None
        parts, files = [], []
        for index in range(PARTS - 1 if fault == "missing_part" else PARTS):
            name = f"part_{index}.obj"
            data = tetrahedron(index * 2)
            if index == 0:
                data = DEGENERATE.get(fault, data)
            failed = index == 0 and fault == "worker_failed_part"
            with (context.staging_dir / name).open("xb") as output:
                output.write(data)
            files.append({"relative_name": name, "byte_length": len(data),
                          "sha256": hashlib.sha256(data).hexdigest()})
            parts.append({"component_id": f"part_{index}", "part_index": index,
                          "filename": name, "format": "obj", "role": "part_mesh",
                          "status": "failed" if failed else "valid",
                          "failure_reason": "reference fault" if failed else None,
                          "parent_id": None, "local_transform": list(IDENTITY)})
        description = {
            "description_version": "1.0", "task_shape": "image_part_mask", "parts": parts,
            "normalization_transform": list(IDENTITY),
            "inverse_normalization_transform": list(IDENTITY),
            "coordinates": {"axes": "unknown", "handedness": "unknown", "units": "unknown",
                            "scale_assumption": "unknown"},
            "materials": {"status": "none", "filenames": []},
            "provenance_notes": {
                "preprocessing_path": "none", "effective_seed": 0,
                "declared_cpu_fallbacks": [], "transformations": [],
                "reproducibility_limits": ["cpu reference adapter; geometry is synthetic"]},
        }
        return {"description": description, "files": files}

    def release(self, context):
        return {"released": True}
