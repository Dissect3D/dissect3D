"""Controlled whole-mesh operation. The engine validates the candidate."""
import hashlib


class Adapter:
    def describe(self):
        return {
            "adapter_id": "ref.whole-mesh-glb.adapter",
            "adapter_revision": "1.0",
            "features": ["cooperative_cancel"],
            "interface_version": "1.0",
        }

    def validate(self, request, context):
        return []

    def load(self, resolution, resources, context):
        return {"loaded": True}

    def execute(self, attempt, context):
        data = context.read_input("mesh")
        name = "mesh.glb"
        with (context.staging_dir / name).open("xb") as output:
            output.write(data)
        return {"description": {"provenance_notes": {}}, "files": [{
            "relative_name": name,
            "byte_length": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
        }]}

    def release(self, context):
        return {"released": True}
