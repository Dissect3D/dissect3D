"""CPU reference adapter for mesh_part_segmentation and mesh_part_completion.

Test-only and not production support. Segmentation assigns the captured
mesh's faces deterministically: face 0 and 1 to part_0, face 2 to part_1,
and any remaining faces unassigned. Completion emits two closed tetrahedra
in a declared normalized frame with unknown units and scale.
"""

import hashlib
import os
import socket
import time

IDENTITY = [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0]
# Column-major uniform scale by 0.5 and its inverse.
HALF = [0.5, 0.0, 0.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 0.0, 0.5, 0.0, 0.0, 0.0, 0.0, 1.0]
DOUBLE = [2.0, 0.0, 0.0, 0.0, 0.0, 2.0, 0.0, 0.0, 0.0, 0.0, 2.0, 0.0, 0.0, 0.0, 0.0, 1.0]
SEGMENT_TASK = "ref.mesh-segment"
COMPLETE_TASK = "ref.mesh-complete"

DEGENERATE = {
    "placeholder_single_vertex": b"v 0.0 0.0 0.0\n",
    "zero_area_triangle": b"v 0.0 0.0 0.0\nv 1.0 0.0 0.0\nv 2.0 0.0 0.0\nf 1 2 3\n",
}


def parse_obj(data):
    vertices, faces = [], []
    for line in data.decode("utf-8").splitlines():
        fields = line.split()
        if fields[:1] == ["v"]:
            vertices.append(tuple(float(value) for value in fields[1:4]))
        elif fields[:1] == ["f"]:
            faces.append(tuple(int(field.split("/")[0]) for field in fields[1:]))
    return vertices, faces


def obj_for_faces(vertices, faces):
    used = sorted({index for face in faces for index in face})
    renumber = {old: new + 1 for new, old in enumerate(used)}
    lines = ["v {} {} {}".format(*vertices[index - 1]) for index in used]
    lines += ["f " + " ".join(str(renumber[index]) for index in face) for face in faces]
    return ("\n".join(lines) + "\n").encode("ascii")


def tetrahedron(offset):
    x = float(offset)
    return (f"v {x} 0.0 0.0\nv {x + 1.0} 0.0 0.0\nv {x} 1.0 0.0\nv {x} 0.0 1.0\n"
            "f 1 2 3\nf 1 2 4\nf 2 3 4\nf 1 3 4\n").encode("ascii")


def part(index, name):
    return {"component_id": f"part_{index}", "part_index": index, "filename": name,
            "format": "obj", "role": "part_mesh", "status": "valid", "failure_reason": None,
            "parent_id": None, "local_transform": list(IDENTITY)}


class Adapter:
    def __init__(self):
        self.task = None

    def describe(self):
        return {"adapter_id": "ref.mesh-part-processing.adapter", "adapter_revision": "1.0",
                "features": ["cooperative_cancel"], "interface_version": "1.0"}

    def validate(self, request, context):
        task = request.get("task", {}).get("id")
        if task not in (SEGMENT_TASK, COMPLETE_TASK):
            return [{"severity": "error", "code": "unsupported_task"}]
        return []

    def load(self, resolution, resources, context):
        self.task = resolution["task"]["id"]
        return {"loaded": True}

    def execute(self, attempt, context):
        fault = os.environ.get("DISSECT3D_TEST_ADAPTER_FAULT", "")
        vertices, faces = parse_obj(context.read_input("mesh"))
        context.report_progress("process", 0.5)
        if fault == "outbound_network_connect":
            socket.create_connection(("127.0.0.1", 9), timeout=1).close()
        elif fault == "undeclared_cpu_fallback":
            context.record_fallback("reference.undeclared_op", "reference fault")
        elif fault == "cancel_wait":
            while not context.is_canceled():
                time.sleep(0.02)
            return None
        if self.task == SEGMENT_TASK:
            return self._segment(context, vertices, faces, fault)
        return self._complete(context, fault)

    def _segment(self, context, vertices, faces, fault):
        assignment = [[0, 1], [2]]
        unassigned = list(range(3, len(faces)))
        if fault == "segmentation_overlap":
            assignment = [[0, 1], [1, 2]]
        elif fault == "segmentation_oob_face":
            assignment = [[0, 1], [2, 99]]
        elif fault == "segmentation_omitted_face":
            unassigned = []
        parts, files = [], []
        for index, indices in enumerate(assignment):
            name = f"part_{index}.obj"
            selected = [faces[i] for i in indices if i < len(faces)]
            data = obj_for_faces(vertices, selected)
            files.append(self._write(context, name, data))
            entry = part(index, name)
            entry["source_face_indices"] = indices
            parts.append(entry)
        description = self._description("mesh_part_segmentation", parts, IDENTITY, IDENTITY)
        description["unassigned_input_faces"] = unassigned
        return {"description": description, "files": files}

    def _complete(self, context, fault):
        parts, files = [], []
        for index in range(1 if fault == "missing_part" else 2):
            name = f"part_{index}.obj"
            data = tetrahedron(index * 2)
            if index == 0:
                data = DEGENERATE.get(fault, data)
            files.append(self._write(context, name, data))
            entry = part(index, name)
            if index == 0 and fault == "worker_failed_part":
                entry["status"], entry["failure_reason"] = "failed", "reference fault"
            parts.append(entry)
        description = self._description("mesh_part_completion", parts, HALF, DOUBLE)
        return {"description": description, "files": files}

    @staticmethod
    def _write(context, name, data):
        with (context.staging_dir / name).open("xb") as output:
            output.write(data)
        return {"relative_name": name, "byte_length": len(data),
                "sha256": hashlib.sha256(data).hexdigest()}

    @staticmethod
    def _description(shape, parts, normalization, inverse):
        return {
            "description_version": "1.0", "task_shape": shape, "parts": parts,
            "normalization_transform": list(normalization),
            "inverse_normalization_transform": list(inverse),
            "coordinates": {"axes": "unknown", "handedness": "unknown", "units": "unknown",
                            "scale_assumption": "unknown"},
            "materials": {"status": "none", "filenames": []},
            "provenance_notes": {
                "preprocessing_path": "none", "effective_seed": 0,
                "declared_cpu_fallbacks": [], "transformations": [],
                "reproducibility_limits": ["cpu reference adapter; geometry is synthetic"]},
        }

    def release(self, context):
        return {"released": True}
