# Third-Party Notices

Dissect3D Core is licensed under the [Apache License, Version 2.0](LICENSE).
Third-party dependencies, managed runtimes, adapter overlays, and model weights
retain their own licenses and access terms.

## Rust Core Dependencies

The source repository defines the Rust license policy in `deny.toml`.
The release inventory in `sbom.cdx.json` covers staged files and locked
dependencies. It can include build, development and other platform dependencies.
Review the license and notice obligations for each final payload separately.

## PartCrafter Integration (`adapters/partcrafter/`)

When using the PartCrafter object integration, the following upstream components
and terms apply (see also `adapters/partcrafter/partcrafter_object/NOTICE` and
`adapters/partcrafter/partcrafter_object/PROVENANCE.md`):

- **PartCrafter** (MIT License) — Copyright (c) 2025 Yuchen Lin (`wgsxm/PartCrafter`).
- **TripoSG** (MIT License) — Copyright (c) 2025 VAST-AI-Research and contributors (`VAST-AI-Research/TripoSG`).
- **Meta DINOv2** (Apache License, Version 2.0) — Copyright (c) Meta Platforms, Inc. and affiliates (`facebook/dinov2`, auxiliary `image_encoder_dinov2` / `feature_extractor_dinov2` assets).
- **Hugging Face Diffusers v0.30.3** (Apache License, Version 2.0) — Copyright 2024 HunyuanDiT Authors, Qixun Wang, and The HuggingFace Team.
- **VAST-AI-Research MIDI-3D** (Apache License, Version 2.0) — attention processor adaptations.
- **PartCrafter Transformer (`partcrafter_transformer.py`)** — Acquired directly from the upstream publisher during runtime preparation (not bundled in Dissect3D Core or the Windows overlay). Retains its embedded HunyuanDiT statement and Tencent Hunyuan Community License Agreement, including territorial restrictions. Users are responsible for verifying applicability before preparation.
- **Microsoft Visual C++ Redistributable DLLs (Windows overlay)** — `msvcp140.dll` and `vcomp140.dll` from Visual Studio Build Tools x64 `VC/Redist`, accompanied by `dissect3d-notices/vc-redist.html` inside the Windows overlay archive.

## Model Weights and Runtime Archives

Model weights (e.g., Hugging Face repositories) and Python runtime archives
(CPython, PyTorch, PyPI wheels) are downloaded directly from their declared
upstream origins during explicit preparation (`models prepare` / `runtimes prepare`)
or supplied via a verified local offline set (`DISSECT3D_OFFLINE_SET`). They are
not redistributed in Dissect3D Core binaries.
