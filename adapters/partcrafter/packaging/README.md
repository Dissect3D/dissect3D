# PartCrafter evaluation inputs

The maintainer wheel and Windows overlay contain the adapter and supporting
backend. Managed preparation installs the exact upstream transformer as a
separate `python_module` component. Use an engine that supports that component
and the matching evaluation catalog. The package stays at development status.

Use `runtimes show` for source and license details. The publisher file includes
the Tencent Hunyuan Community License Agreement and acceptable use policy.

The [runtime lock](runtime-lock.json) pins the exact publisher URL, byte length,
and SHA-256 under `publisher_transformer`. An ordinary online preparation
downloads that component from the specified publisher endpoint. For an
[offline preparation](../../../README.md#offline-preparation), supply those
exact bytes under the SHA-256 filename alongside the other declared files.
Keep the original file and its embedded notices. The module is installed with
the sealed runtime. Worker imports use the installed copy offline.

Use the pinned Python dependencies and explicitly supply the pinned publisher
file for source-checkout CPU adapter tests. With those dependencies on
`PYTHONPATH` or installed in your test interpreter, run this from the
repository root.

```sh
python -B adapters/partcrafter/packaging/run_adapter_tests.py --transformer PATH_TO_PINNED_FILE
```

The runner checks the file's length and digest before importing it. To run a
protected suite with the same publisher file, append the usual `discover`
arguments after the path. The runner does not download any inputs.

Maintainer archive verification with `build_bundle.py --artifact-origin`
checks only the two archives at that origin. The publisher transformer has
its own source in the generated catalog. Local catalog assembly and the
standard-library packaging tests require no publisher file or network access.

## Model terms

The [builder](build_bundle.py) publishes one shared `LICENSE_NOTICE` in the
model and runtime declarations. Follow [the consent contract](../../../docs/compatibility.md#license-acceptance).
[Full terms and Exhibit A](terms/LICENSE-Tencent-Hunyuan.txt) and the
[section 3(d) notice](terms/Notice) come from the verified [publisher file](https://github.com/wgsxm/PartCrafter/blob/3d773bf02fad51c7ab31a5615573fec93b287b30/src/models/transformers/partcrafter_transformer.py#L12-L88).
Only the Python comment markers and surrounding whitespace were removed.
The original policy has a placeholder modification date. Recheck the
applicable policy before release and reissue the catalog when terms change.
Keep the publisher file outside the maintainer archives. See [publication review](../../../packaging/README.md).
