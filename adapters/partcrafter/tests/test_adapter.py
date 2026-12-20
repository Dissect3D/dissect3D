import ast
from contextlib import ExitStack
from io import BytesIO
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch


ROOT = Path(__file__).resolve().parents[1]
PIPELINE = ROOT / "partcrafter_object/pipelines/pipeline_partcrafter.py"
sys.path.insert(0, str(ROOT))


def pipeline_call(values):
    """Exercise the real pipeline body with lightweight numerical dependencies."""
    tree = ast.parse(PIPELINE.read_bytes())
    pipeline = next(node for node in tree.body if isinstance(node, ast.ClassDef))
    call = next(node for node in pipeline.body if isinstance(node, ast.FunctionDef)
                and node.name == "__call__")
    call.decorator_list = []
    tree.body = [*ast.parse("from __future__ import annotations").body, call]
    code = compile(tree, str(PIPELINE), "exec")
    exec(code, values)
    return values["__call__"]


class AdapterTests(unittest.TestCase):
    def adapter(self):
        self.assertIsNotNone(importlib.util.find_spec("partcrafter_adapter"), "adapter module missing")
        from partcrafter_adapter import Adapter
        return Adapter()

    def test_wrong_task_or_variant_is_rejected(self):
        adapter = self.adapter()
        selection = {
            "support_ref": "partcrafter.object@1.0",
            "runtime_ref": "partcrafter.win-cuda@1.0",
            "task": {"id": "partcrafter.object", "version": "1.0"},
            "task_shape": "image_part_count",
            "variant": "cuda-fp16",
        }
        self.assertEqual(adapter.validate(selection, None), [])
        for field in selection:
            findings = adapter.validate({**selection, field: "wrong"}, None)
            self.assertEqual(findings[0]["severity"], "error", field)

    def test_load_without_a_granted_cuda_device_refuses(self):
        with self.assertRaisesRegex(ValueError, "CUDA grant"):
            self.adapter().load({}, {}, SimpleNamespace(logical_device=None))

    def test_load_requires_exact_local_members_before_calling_the_resolver(self):
        from dissect3d_adapter_host.context import OfflineDependencyMissingError

        adapter = self.adapter()
        members = (
            "model_index.json", "feature_extractor_dinov2/preprocessor_config.json",
            "image_encoder_dinov2/config.json", "image_encoder_dinov2/model.safetensors",
            "scheduler/scheduler_config.json", "transformer/config.json",
            "transformer/diffusion_pytorch_model.safetensors", "vae/config.json",
            "vae/diffusion_pytorch_model.safetensors",
        )
        context = SimpleNamespace(logical_device="cuda:0")
        with tempfile.TemporaryDirectory() as path, patch("partcrafter_adapter.load_pipeline") as load:
            root = Path(path)
            for member in members:
                file = root / member
                file.parent.mkdir(exist_ok=True)
                file.touch()
            resolution = {"asset_files": {"partcrafter-object": [str(root / name) for name in members]}}
            load.return_value = object(), object()
            self.assertEqual(adapter.load(resolution, {}, context), {"loaded": True})
            load.assert_called_once_with(root, "cuda:0", context)
            load.reset_mock()
            (root / members[-1]).unlink()
            with self.assertRaises(OfflineDependencyMissingError):
                adapter.load(resolution, {}, context)
            load.assert_not_called()

    def test_cancellation_at_decode_boundary_returns_without_staging(self):
        adapter = self.adapter()
        context = Mock()
        context.is_canceled.side_effect = [False, False, True]

        def pipeline(**settings):
            settings["before_decode"](0)
            self.fail("canceled attempt entered mesh decoding")

        adapter.pipeline = pipeline
        adapter.generator = Mock()
        with patch("partcrafter_adapter.condition_image"):
            self.assertIsNone(adapter.execute({"effective_parameters": {"num_parts": 1}}, context))
        context.record_fallback.assert_not_called()
        self.assertEqual(adapter.release(context), {"released": True})

    def test_normal_decode_does_not_invoke_the_fallback_guard(self):
        adapter = self.adapter()
        cases = {
            "none": ["partcrafter.marching_cubes.cpu"],
            "alpha_crop": ["partcrafter.alpha_png.cpu", "partcrafter.marching_cubes.cpu"],
        }
        for mode, stages in cases.items():
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as path:
                context = Mock(staging_dir=Path(path))
                context.is_canceled.return_value = False
                context.record_fallback.side_effect = AssertionError("unexpected CPU fallback")
                mesh = Mock()
                mesh.export.return_value = "v 0 0 0\n"

                def pipeline(**settings):
                    settings["before_decode"](0)
                    return SimpleNamespace(meshes=[mesh])

                adapter.pipeline = pipeline
                adapter.generator = Mock()
                with patch("partcrafter_adapter.condition_image"):
                    result = adapter.execute({"effective_parameters": {
                        "num_parts": 1, "image_preparation": mode,
                    }}, context)
                notes = result["description"]["provenance_notes"]
                self.assertEqual(notes["pipeline_stages"], stages)
                self.assertEqual(notes["declared_cpu_fallbacks"], [])

    def test_execute_uses_captured_image_fixed_choices_and_ordered_failed_slot(self):
        adapter = self.adapter()
        with tempfile.TemporaryDirectory() as path:
            context = Mock(staging_dir=Path(path))
            context.is_canceled.return_value = False
            context.read_input.return_value = b"captured PNG"
            pipeline = Mock()
            mesh = Mock()
            mesh.export.return_value = "v 0 0 0\n"
            pipeline.return_value.meshes = [mesh, None]
            adapter.pipeline = pipeline
            adapter.generator = Mock()
            image = object()
            with patch("partcrafter_adapter.condition_image", return_value=image) as condition:
                result = adapter.execute(
                    {"effective_parameters": {"num_parts": 2, "image_preparation": "none"}},
                    context,
                )
            context.read_input.assert_called_once_with("image")
            condition.assert_called_once_with(b"captured PNG", "none", context)
            call = pipeline.call_args.kwargs
            self.assertEqual(call["image"], [image, image])
            self.assertEqual(call["attention_kwargs"], {"num_parts": 2})
            self.assertEqual(call["num_tokens"], 1024)
            self.assertEqual(call["num_inference_steps"], 50)
            self.assertEqual(call["guidance_scale"], 7.0)
            self.assertEqual(call["max_num_expanded_coords"], 1_000_000_000)
            self.assertIs(call["use_flash_decoder"], False)
            adapter.generator.assert_called_once_with(0)
            self.assertEqual([part["status"] for part in result["description"]["parts"]],
                             ["valid", "failed"])
            failure = result["description"]["parts"][1]
            self.assertEqual(failure["part_index"], 1)
            self.assertIsNone(failure["filename"])
            self.assertEqual(failure["failure_reason"], "mesh_decode_failed")
            self.assertEqual(sorted(p.name for p in Path(path).iterdir()), ["part_0.obj"])
            self.assertEqual(adapter.release(context), {"released": True})
            self.assertIsNone(adapter.pipeline)


class DecoderTests(unittest.TestCase):
    def test_fixed_off_keeps_ordinary_processor_and_enabled_control_switches(self):
        from partcrafter_object.models.attention_processor import (
            FlashTripo2AttnProcessor2_0, TripoSGAttnProcessor2_0,
        )
        from partcrafter_object.models.autoencoders.autoencoder_kl_triposg import TripoSGVAEModel

        self.assertTrue(PIPELINE.is_file(), "maintained pinned pipeline missing")
        for enabled, expected in [(False, TripoSGAttnProcessor2_0),
                                  (True, FlashTripo2AttnProcessor2_0)]:
            with self.subTest(enabled=enabled):
                processor_at_decode = []
                vae = TripoSGVAEModel(
                    width_encoder=32, width_decoder=32, num_attention_heads=2,
                    num_layers_encoder=1, num_layers_decoder=1,
                )

                def decode(*_args, **_kwargs):
                    processor = vae.decoder.blocks[-1].attn2.processor
                    return SimpleNamespace(sample=type(processor))

                vae.decode = decode
                latents = MagicMock(shape=(1,))
                latents.dtype = "dtype"
                scheduler = Mock(order=1)
                scheduler.step.return_value = (latents,)
                pipeline = MagicMock(
                    vae=vae,
                    scheduler=scheduler,
                    image_encoder_dinov2=Mock(dtype="dtype"),
                    do_classifier_free_guidance=False,
                    interrupt=False,
                )
                pipeline.encode_image.return_value = (SimpleNamespace(dtype="dtype"), object())
                pipeline.prepare_latents.return_value = latents
                pipeline.transformer.return_value = (Mock(),)

                def geometry(decoder, *args, **kwargs):
                    processor_at_decode.append(decoder(None))
                    return Mock(), []

                values = {
                    "PIL": SimpleNamespace(Image=SimpleNamespace(Image=type("Image", (), {}))),
                    "retrieve_timesteps": lambda *a: ([Mock()], 1),
                    "hierarchical_extract_geometry": geometry,
                    "trimesh": Mock(), "np": Mock(), "torch": Mock(),
                    "PartCrafterPipelineOutput": SimpleNamespace,
                }
                call = pipeline_call(values)
                steps = []
                call(pipeline, [object()], use_flash_decoder=enabled,
                     callback_on_step_end=lambda _p, i, _t, _k: steps.append(i) or {})
                self.assertEqual(steps, [0])
                self.assertEqual(processor_at_decode, [expected])


class ConditioningTests(unittest.TestCase):
    def test_none_preserves_png_pixels_and_alpha_crop_composites_on_white(self):
        from PIL import Image
        from partcrafter_object.conditioning import condition_image

        # Four pixels across, one foreground row. The odd aspect difference
        # leaves a three-row result under the upstream floor-padding rule.
        source = Image.new("RGBA", (6, 3))
        source.paste((255, 0, 0, 255), (1, 1, 5, 2))
        source.putpixel((2, 1), (0, 0, 255, 128))
        stream = BytesIO()
        source.save(stream, format="PNG")
        context = Mock(logical_device="cpu")
        unchanged = condition_image(stream.getvalue(), "none", context)
        self.assertEqual(unchanged.mode, "RGBA")
        self.assertEqual(unchanged.tobytes(), source.tobytes())
        context.record_fallback.assert_not_called()
        cropped = condition_image(stream.getvalue(), "alpha_crop", context)
        context.record_fallback.assert_not_called()
        self.assertEqual(cropped.mode, "RGB")
        self.assertEqual(cropped.size, (4, 3))
        white_row = bytes([255] * 12)
        self.assertEqual(cropped.tobytes(), white_row + bytes([
            255, 0, 0, 126, 126, 255, 255, 0, 0, 255, 0, 0,
        ]) + white_row)


class ComponentLoadTests(unittest.TestCase):
    def test_loader_pins_every_component_to_its_local_directory(self):
        import torch
        from transformers import BitImageProcessor, Dinov2Model
        from partcrafter_adapter import load_pipeline
        from partcrafter_object.models.autoencoders.autoencoder_kl_triposg import TripoSGVAEModel
        from partcrafter_object.models.transformers.partcrafter_transformer import PartCrafterDiTModel
        from partcrafter_object.schedulers.scheduling_rectified_flow import RectifiedFlowScheduler

        sources = {
            "vae": TripoSGVAEModel,
            "transformer": PartCrafterDiTModel,
            "scheduler": RectifiedFlowScheduler,
            "image_encoder_dinov2": Dinov2Model,
            "feature_extractor_dinov2": BitImageProcessor,
        }
        weights = {"vae", "transformer", "image_encoder_dinov2"}
        with tempfile.TemporaryDirectory() as path, ExitStack() as stack:
            loaders = {name: stack.enter_context(patch.object(cls, "from_pretrained"))
                       for name, cls in sources.items()}
            pipeline = stack.enter_context(patch(
                "partcrafter_object.pipelines.pipeline_partcrafter.PartCrafterPipeline"
            ))
            loaded, _ = load_pipeline(Path(path), "cuda:0", SimpleNamespace(is_canceled=lambda: False))
            for component, loader in loaders.items():
                args = {"local_files_only": True}
                if component in weights:
                    args.update(torch_dtype=torch.float16, use_safetensors=True)
                loader.assert_called_once_with(str(Path(path) / component), **args)
            pipeline.assert_called_once_with(**{name: loader.return_value
                                               for name, loader in loaders.items()})
            loaded.to.assert_called_once_with("cuda:0")
            loaded.set_progress_bar_config.assert_called_once_with(disable=True)
