"""Exercise the actual PartCrafter query projection without downloading weights."""
from contextlib import ExitStack
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


class DecoderPrecisionTests(unittest.TestCase):
    def test_fp16_loader_includes_nonpersistent_frequency_buffer(self):
        import torch
        from transformers import BitImageProcessor, Dinov2Model
        from partcrafter_adapter import load_pipeline
        from partcrafter_object.models.autoencoders.autoencoder_kl_triposg import TripoSGVAEModel
        from partcrafter_object.models.transformers.partcrafter_transformer import PartCrafterDiTModel
        from partcrafter_object.schedulers.scheduling_rectified_flow import RectifiedFlowScheduler

        vae = TripoSGVAEModel(width_encoder=32, width_decoder=32, num_attention_heads=2,
                             num_layers_encoder=1, num_layers_decoder=1)
        # Simulate checkpoint loading. The frequency buffer is absent from the state dict.
        for parameter in vae.parameters():
            parameter.requires_grad_(False)
            parameter.data = parameter.data.half()
        self.assertNotIn("embedder.frequencies", vae.state_dict())
        self.assertEqual(vae.embedder.frequencies.dtype, torch.float32)
        with ExitStack() as stack:
            for cls in (PartCrafterDiTModel, RectifiedFlowScheduler, Dinov2Model, BitImageProcessor):
                stack.enter_context(patch.object(cls, "from_pretrained"))
            stack.enter_context(patch.object(TripoSGVAEModel, "from_pretrained", return_value=vae))
            pipeline = stack.enter_context(patch(
                "partcrafter_object.pipelines.pipeline_partcrafter.PartCrafterPipeline"
            ))
            pipeline.return_value.vae = vae
            load_pipeline(Path("."), "cuda:0", SimpleNamespace(is_canceled=lambda: False))

        points = torch.zeros((1, 2, 3), dtype=torch.float16)
        projected = vae.decoder.proj_query(vae.embedder(points))
        self.assertEqual(projected.dtype, torch.float16)
        self.assertEqual(projected.shape, (1, 2, 32))
        self.assertTrue(torch.isfinite(projected).all())
