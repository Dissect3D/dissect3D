# PartCrafter object source

The inference modules in this directory come from PartCrafter commit
`3d773bf02fad51c7ab31a5615573fec93b287b30`, inspected 2026-12-17.
The upstream ZIP had SHA-256
`cbf17814a3c6a4077df90b31a8d21dcd2d2a6af86e3834337b9d052af2ff9052`.
Maintained Python source uses LF and trims trailing whitespace. The upstream
license, third-party notices in the retained source, and NOTICE accompany
this copy. The separate publisher transformer retains the exact source bytes.
[PartCrafter source at the pinned revision](https://github.com/wgsxm/PartCrafter/tree/3d773bf02fad51c7ab31a5615573fec93b287b30)

| Change | Upstream preimage and local behavior |
| --- | --- |
| M1 | `scripts/inference_partcrafter.py` and `src/utils/image_utils.py` assume CUDA. The adapter checks the assigned logical device and fixed FP16 variant. |
| M2 | `scripts/inference_partcrafter.py` calls `snapshot_download`. The adapter checks the exact prepared members and loads each component from an absolute local directory. The object weight pin is `69a0ffc1dad5e48e7e5ed91c0609f2b1276eb31f`. |
| M3 | The object CLI's remote part suggestion and style transfer are excluded. The captured request supplies the part count. |
| M4 | The object CLI initializes RMBG before it opens the image. The adapter includes neither that initialization nor its code or assets. |
| M5 | The valid-alpha branch in `src/utils/image_utils.py` is implemented over captured PNG bytes with area resize, histogram, foreground crop, white composite and padding. Invalid alpha is refused. |
| M6 | The pipeline's decoder swallows all exceptions and the object CLI supplies dummy geometry. The adapter reports indexed failed slots, preserves typed infrastructure failures and exits cooperatively at step and decode boundaries. Its step callback keeps the live latents path and removes lookups of undefined scene embeddings. |
| M7 | `src/models/autoencoders/autoencoder_kl_triposg.py` imports `torch_cluster.fps` at module scope. The maintained copy imports it only in the encoder. |
| M8 | Upstream `scripts/inference_partcrafter.py:105` transfers the pipeline with an explicit dtype (inspected 2026-12-24). After loading FP16 weights, the adapter also converts the VAE's floating buffers to FP16 before device transfer. This keeps the nonpersistent frequencies in `src/models/embeddings.py` at the same precision as the decoder query projection. |
| Flash decoder | At `src/pipelines/pipeline_partcrafter.py:319`, the upstream preimage calls `self.vae.set_flash_decoder()` unconditionally. The maintained backend excludes the optional FlashVDM processor and its VAE setter. The separately acquired transformer retains its unmodified helper methods. The ordinary adapter passes `False` explicitly and does not invoke either method. The pipeline rejects `True` before encoding or denoising. The ordinary last-block processor and its attention calculations remain as pinned upstream. |
| Grid generation | Omit the unused NumPy helper `generate_dense_grid_points` from `utils/inference_utils.py`. The inference path still uses the original `generate_dense_grid_points_gpu`. |
| Raw OBJ | The upstream pipeline constructs Trimesh with default processing, which merges coincident vertices. The local pipeline disables that processing. The adapter exports vertices in decoded bounds with FP32 round-trip precision, preserving vertex order and face winding with OBJ's one-based indices. |

The remaining module edits restrict imports to this package or to the
dependencies used by the object inference path. The original Hunyuan agreement
is embedded in the publisher transformer. The adapter loads that module through
the same package import after managed preparation installs the verified bytes
in `partcrafter_object/models/transformers/partcrafter_transformer.py`.
The [runtime lock](../packaging/runtime-lock.json) identifies the publisher file.
