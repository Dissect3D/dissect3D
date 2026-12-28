# PartCrafter evaluation inputs

The maintainer wheel and Windows overlay contain the adapter and supporting
backend. Managed preparation installs the exact upstream transformer as a
separate `python_module` component. Use an engine that supports that component
and the matching evaluation catalog. The package stays at development status.

Check `runtimes show` for the component source and rights information. Before
preparation, read the applicable publisher terms and confirm that acquisition
and use are authorized for your situation. The file carries the Tencent Hunyuan
Community License Agreement and acceptable use policy. The rights review for
the remainder of the backend, weights, CRTs, and other dependencies is separate.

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
