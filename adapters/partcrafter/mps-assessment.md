# PartCrafter Apple Silicon assessment

The Windows candidate pins PartCrafter source `3d773bf02fad51c7ab31a5615573fec93b287b30`
and object assets `69a0ffc1dad5e48e7e5ed91c0609f2b1276eb31f`. The runtime lock
records the exact interpreter, wheel versions, ABI tags, and source digests
inspected for this assessment. A macOS runtime and profile need their own locks
and native measurements.

| Closure component | Assessment for an Apple Silicon profile |
| --- | --- |
| CPython 3.11.13 and the six-file shared adapter host | The host is Python source. A separately pinned macOS arm64 interpreter and native guardian evidence are required. |
| PyTorch `2.5.1+cu124` and torchvision `0.20.1+cu124` | The locked Windows CUDA wheels are incompatible. A macOS arm64 build, an explicit MPS device and an assessed precision are required. |
| Each transitive wheel | The inventory below classifies its exact pinned artifact. Native imports, image pixels, geometry conversion, and the replacement dependency closure need profile-specific checks. |
| VC++ runtime DLLs | Windows-only native binaries. |
| PyG `torch_cluster 1.6.3+pt25cu124` | The representative Windows probe inventory includes this wheel. The initial decode-only closure leaves this encoder dependency behind the M7 lazy import. The macOS decode path still needs an absence-control check. |
| Object transformer, VAE, DINOv2 and scheduler assets | The pinned JSON and Safetensors bytes are device-independent inputs. Their local loader and numerical behavior require native evidence. |
| Attention and latent generation | Compatible with modifications. The maintained non-flash decoder retains `TripoSGAttnProcessor2_0`; it calls PyTorch SDPA on the full query, key, and value tensors. The excluded flash processor can select top-k keys and values. The pipeline casts input and transformer output using the loaded DINOv2 dtype, and creates initial latents with the selected device generator. A pinned MPS run must verify the actual operator/dtype coverage, including local and global attention. |
| Mesh decoding and extraction | Incompatible as pinned for MPS. `expand_edge_region_fast` still allocates its dense workspace on CUDA. This resolves to the granted visible ordinal in the Windows worker. An MPS variant must carry the allocated tensor's device through this operation and verify scatter/index, pooling, interpolation, and memory behavior. The original explicit CPU integer index conversion and float32 CPU marching cubes are covered by the declared mesh-extraction operation. |
| PNG conditioning and mesh extraction | The exact OpenCV alpha assessment and captured conditioned pixels are qualification inputs. The CPU operations for indexing and marching cubes remain declared. |

The current support declaration selects Windows CUDA. A later MPS evaluation
requires separately accepted catalog identities, platform preflight and
ownership of any compatibility change.

The compatibility classifications above come from code inspection at the
T-01 adapter tree `317fe44a72597c2c324ecf26f104d96bc467dab7` on
2026-12-17. The entry point checks the logical `cuda:0` grant and loads
FP16 weights. An MPS variant needs an eligible MPS grant, a declared
dtype, an MPS-compatible generator or a separately declared and verified
generation path, and an alternative to the remaining CUDA allocation.
The flow scheduler prepares sigmas as float32 and the pipeline has an MPS
cast-back branch. This supports assessment of that path without proving
native inference. The decoder's M7 path keeps `torch_cluster.fps` inside
the sparse encoder, which image-conditioned generation does not call.
The native Windows CPU probe verified the packaged decoder import and
tiny decode with `torch_cluster` absent.
[Adapter device and precision](partcrafter_adapter.py) ·
[Object pipeline](partcrafter_object/pipelines/pipeline_partcrafter.py) ·
[Attention processors](partcrafter_object/models/attention_processor.py) ·
[Geometry device and indexing](partcrafter_object/utils/inference_utils.py) ·
[Encoder and decoder](partcrafter_object/models/autoencoders/autoencoder_kl_triposg.py) ·
[PyTorch MPS device documentation](https://docs.pytorch.org/docs/stable/notes/mps.html)

The prepared model uses ordinary local JSON and Safetensors readers.
The nine exact asset paths and digests are recorded in the
[asset lock](packaging/assets-lock.json). The `none` path keeps Pillow's
PNG pixels. The valid-alpha path uses OpenCV area resize and the
opt-in admission validator, then white compositing and padding with the
granted tensor device. On MPS, the PNG libraries must be rebuilt or
replaced at compatible pins and the resulting conditioning pixels must
be compared with the accepted reference.

## Pinned wheel inventory

The evidence for each row is inspection of the declared Python, ABI and
platform tags of the exact artifact in the
[runtime lock](packaging/runtime-lock.json) on 2026-12-17. A compatible
artifact classification covers its declared wheel platform. The pinned
macOS dependency closure and import checks remain separate evidence.

| Dependency | Pinned version | Wheel tags | Apple Silicon artifact classification |
| --- | --- | --- | --- |

| accelerate | `1.13.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| annotated-doc | `0.0.4` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| anyio | `4.13.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| certifi | `2026.2.25` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| charset-normalizer | `3.4.7` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| click | `8.3.2` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| colorama | `0.4.6` | `py2.py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| diffusers | `0.37.1` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| einops | `0.8.2` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| filelock | `3.28.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| fsspec | `2026.3.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| h11 | `0.16.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| hf-xet | `1.4.3` | `cp37-abi3-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| httpcore | `1.0.9` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| httpx | `0.28.1` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| huggingface-hub | `1.11.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| idna | `3.11` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| imageio | `2.37.3` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| importlib-metadata | `9.0.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| jinja2 | `3.1.6` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| lazy-loader | `0.5` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| markdown-it-py | `4.0.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| markupsafe | `3.0.3` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| mdurl | `0.1.2` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| mpmath | `1.3.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| networkx | `3.6.1` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| numpy | `1.26.4` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| omegaconf | `2.4.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| opencv-python | `4.11.0.86` | `cp37-abi3-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| packaging | `26.1` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| pillow | `12.2.0` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| psutil | `7.2.2` | `cp37-abi3-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| pygments | `2.20.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| pyyaml | `6.0.3` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| regex | `2026.4.4` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| requests | `2.33.1` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| rich | `15.0.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| safetensors | `0.7.0` | `cp38-abi3-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| scikit-image | `0.26.0` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| scipy | `1.17.1` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| shellingham | `1.5.4` | `py2.py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| sympy | `1.13.1` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| tifffile | `2026.3.3` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| tokenizers | `0.22.2` | `cp39-abi3-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| torch | `2.5.1+cu124` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| torch-cluster | `1.6.3+pt25cu124` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; representative E1 only |
| torchvision | `0.20.1+cu124` | `cp311-cp311-win_amd64` | Incompatible Windows artifact; requires an arm64 or universal macOS wheel |
| tqdm | `4.67.3` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| transformers | `5.5.4` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| trimesh | `4.11.5` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| typer | `0.24.1` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| typing-extensions | `4.15.0` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| urllib3 | `2.6.3` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |
| zipp | `3.23.1` | `py3-none-any` | Compatible wheel tags; transitive native dependencies need a macOS lock |

## Component rights before release

| Decision | Evidence to carry forward |
| --- | --- |
| Hunyuan terms | Preserve the Hunyuan agreement and territory conditions embedded in the PartCrafter transformer. Resolve downstream notice and distribution obligations. |
| Weight terms | Keep the object model card and exact object revision. Resolve the terms inherited from TripoSG weights before distribution. |
| Image encoder terms | Resolve the bundled DINOv2 encoder and image-processor terms at the pinned asset revision. |
| Redistribution rights | The package locks original publisher sources for weights and prebuilt wheels. Record approval for any distribution of the maintainer wheel, app-local CRT overlay and other redistributed bytes. |
| Component notices | Review Diffusers and MIDI-3D source attribution and notices in the vendored inference path. Preserve upstream notices in distribution artifacts. |

[PartCrafter code](https://github.com/wgsxm/PartCrafter/tree/3d773bf02fad51c7ab31a5615573fec93b287b30) ·
[Pinned model files](https://huggingface.co/wgsxm/PartCrafter/tree/69a0ffc1dad5e48e7e5ed91c0609f2b1276eb31f)
