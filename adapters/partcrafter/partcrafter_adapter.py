"""Dissect3D interface 1.0 adapter for the pinned PartCrafter object model."""

import hashlib
import sys
from pathlib import Path

from dissect3d_adapter_host import AdapterDeviceLostError, AdapterOutOfMemoryError
from dissect3d_adapter_host.context import OfflineDependencyMissingError
from partcrafter_object.conditioning import condition_image


ADAPTER_ID = "partcrafter.object.adapter"
ADAPTER_REVISION = "1.0"
ASSET_ID = "partcrafter-object"
DEFAULT_SEED = 42
SELECTION = {
    "support_ref": "partcrafter.object@1.0",
    "runtime_ref": "partcrafter.win-cuda@1.0",
    "task": {"id": "partcrafter.object", "version": "1.0"},
    "task_shape": "image_part_count",
    "variant": "cuda-fp16",
}
ASSET_MEMBERS = (
    "model_index.json",
    "feature_extractor_dinov2/preprocessor_config.json",
    "image_encoder_dinov2/config.json",
    "image_encoder_dinov2/model.safetensors",
    "scheduler/scheduler_config.json",
    "transformer/config.json",
    "transformer/diffusion_pytorch_model.safetensors",
    "vae/config.json",
    "vae/diffusion_pytorch_model.safetensors",
)
IDENTITY = [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0,
            0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0]


class Canceled(Exception):
    """Unwind the adapter call so the host can release the attempt."""


def checkpoint(context):
    if context.is_canceled():
        raise Canceled()


def prepared_root(resolution):
    files = [Path(path) for path in resolution.get("asset_files", {}).get(ASSET_ID, [])]
    roots = [path.parent for path in files if path.name == "model_index.json"]
    if len(roots) == 1 and roots[0].is_absolute():
        expected = {roots[0] / path for path in ASSET_MEMBERS}
        if len(files) == len(expected) and set(files) == expected:
            if all(path.is_file() for path in expected):
                return roots[0]
    raise OfflineDependencyMissingError("PartCrafter's prepared object assets are incomplete")


def load_pipeline(root, device, context):
    import torch
    from transformers import BitImageProcessor, Dinov2Model
    from partcrafter_object.models.autoencoders.autoencoder_kl_triposg import TripoSGVAEModel
    from partcrafter_object.models.transformers.partcrafter_transformer import PartCrafterDiTModel
    from partcrafter_object.pipelines.pipeline_partcrafter import PartCrafterPipeline
    from partcrafter_object.schedulers.scheduling_rectified_flow import RectifiedFlowScheduler

    def load(cls, member, **kwargs):
        checkpoint(context)
        return cls.from_pretrained(str(root / member), local_files_only=True, **kwargs)

    weights = {"torch_dtype": torch.float16, "use_safetensors": True}
    pipeline = PartCrafterPipeline(
        vae=load(TripoSGVAEModel, "vae", **weights),
        transformer=load(PartCrafterDiTModel, "transformer", **weights),
        scheduler=load(RectifiedFlowScheduler, "scheduler"),
        image_encoder_dinov2=load(Dinov2Model, "image_encoder_dinov2", **weights),
        feature_extractor_dinov2=load(BitImageProcessor, "feature_extractor_dinov2"),
    )
    checkpoint(context)
    # Checkpoint loading leaves the VAE's nonpersistent frequency buffer in FP32.
    pipeline.vae.to(dtype=torch.float16)
    pipeline.to(device)
    pipeline.set_progress_bar_config(disable=True)
    return pipeline, lambda seed: torch.Generator(device=device).manual_seed(seed)


def write_file(root, name, data):
    with (root / name).open("xb") as output:
        output.write(data)
    return {"relative_name": name, "byte_length": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


def export_obj(mesh):
    vertices = getattr(mesh, "vertices", None)
    faces = getattr(mesh, "faces", None)
    if vertices is None or faces is None:
        return mesh.export(file_type="obj")

    # Nine significant digits round-trip FP32, including values near zero.
    positions = "".join(f"v {x:.9g} {y:.9g} {z:.9g}\n" for x, y, z in vertices)
    triangles = "".join(f"f {a + 1} {b + 1} {c + 1}\n" for a, b, c in faces)
    return "# PartCrafter decoded geometry\n" + positions + triangles


def candidate_for(meshes, mode, count, captured, context):
    parts, files = [], []
    for index in range(count):
        checkpoint(context)
        mesh = meshes[index] if index < len(meshes) else None
        component = f"part_{index}"
        name = f"{component}.obj" if mesh is not None else None
        if name is not None:
            files.append(write_file(context.staging_dir, name,
                                    export_obj(mesh).encode("utf-8")))
        parts.append({
            "component_id": component, "part_index": index, "parent_id": None,
            "filename": name, "format": "obj" if name else None, "role": "part_mesh",
            "status": "valid" if name else "failed",
            "failure_reason": None if name else "mesh_decode_failed",
            "local_transform": IDENTITY,
        })

    pipeline_stages = []
    if mode == "alpha_crop":
        pipeline_stages.append("partcrafter.alpha_png.cpu")
    pipeline_stages.append("partcrafter.marching_cubes.cpu")
    description = {
        "description_version": "1.0", "task_shape": "image_part_count", "parts": parts,
        "normalization_transform": IDENTITY, "inverse_normalization_transform": IDENTITY,
        "coordinates": {"axes": "unknown", "handedness": "unknown", "units": "unknown",
                        "scale_assumption": "unknown"},
        "materials": {"status": "none", "filenames": []},
        "provenance_notes": {
            "preprocessing_path": mode, "effective_seed": DEFAULT_SEED, "declared_cpu_fallbacks": [],
            "pipeline_stages": pipeline_stages,
            "transformations": [],
            "reproducibility_limits": ["numerical results depend on the exact runtime and device"],
        },
    }
    if not files:
        # The existing protocol requires one file even when every part failed.
        # Stage the real input as a preview so validation can report the failed
        # index. The strict validator rejects the candidate before publication.
        name = "input_preview.png"
        files.append(write_file(context.staging_dir, name, captured))
        description["auxiliary_files"] = [
            {"filename": name, "format": "png", "role": "preview", "mandatory": False}
        ]
    return {"description": description, "files": files}


def translate_device_failure(error):
    if isinstance(error, getattr(sys.modules.get("torch"), "OutOfMemoryError", ())):
        raise AdapterOutOfMemoryError("PartCrafter exhausted device memory") from error
    if str(error).lower().startswith(("cuda error: device lost", "cuda error: device is lost")):
        raise AdapterDeviceLostError("PartCrafter lost the assigned device") from error


class Adapter:
    def __init__(self):
        self.pipeline = None
        self.generator = None

    def describe(self):
        return {"adapter_id": ADAPTER_ID, "adapter_revision": ADAPTER_REVISION,
                "interface_version": "1.0", "features": ["cooperative_cancel"]}

    def validate(self, resolution, context):
        if any(resolution.get(field) != value for field, value in SELECTION.items()):
            return [{"severity": "error", "code": "incompatible_partcrafter_selection"}]
        return []

    def load(self, resolution, resources, context):
        if context.logical_device != "cuda:0":
            raise ValueError("PartCrafter requires the assigned CUDA grant")
        try:
            root = prepared_root(resolution)
            self.pipeline, self.generator = load_pipeline(root, context.logical_device, context)
        except Canceled:
            return {"loaded": False}
        except (ImportError, FileNotFoundError) as error:
            raise OfflineDependencyMissingError("PartCrafter local dependency is unavailable") from error
        except RuntimeError as error:
            translate_device_failure(error)
            raise
        return {"loaded": True}

    def execute(self, attempt, context):
        params = attempt["effective_parameters"]
        count, mode = params.get("num_parts"), params.get("image_preparation", "none")
        if (set(params) - {"num_parts", "image_preparation"} or type(count) is not int
                or not 1 <= count <= 16 or mode not in ("none", "alpha_crop")):
            raise ValueError("invalid PartCrafter effective parameters")

        def after_step(_pipeline, index, _time, _tensors):
            checkpoint(context)
            context.report_progress("generate", (index + 1) / 50)
            return {}

        def before_decode(index):
            checkpoint(context)
            context.report_progress("decode", index / count)

        try:
            checkpoint(context)
            captured = context.read_input("image")
            image = condition_image(captured, mode, context)
            checkpoint(context)
            outputs = self.pipeline(
                image=[image] * count, attention_kwargs={"num_parts": count},
                generator=self.generator(DEFAULT_SEED), num_tokens=1024, num_inference_steps=50,
                guidance_scale=7.0, max_num_expanded_coords=1_000_000_000,
                use_flash_decoder=False, callback_on_step_end=after_step,
                callback_on_step_end_tensor_inputs=[], before_decode=before_decode,
            )
            checkpoint(context)
            if len(outputs.meshes) > count:
                raise ValueError("PartCrafter returned too many parts")
            return candidate_for(outputs.meshes, mode, count, captured, context)
        except Canceled:
            return None
        except ImportError as error:
            raise OfflineDependencyMissingError("PartCrafter local dependency is unavailable") from error
        except RuntimeError as error:
            translate_device_failure(error)
            raise

    def release(self, context):
        self.pipeline = None
        self.generator = None
        return {"released": True}
