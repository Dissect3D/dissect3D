import argparse

from .host import run


def main():
    parser = argparse.ArgumentParser(description="Dissect3D Python adapter host")
    parser.add_argument("--adapter-module", required=True)
    parser.add_argument("--adapter-class", required=True)
    parser.add_argument("--adapter-file")
    parser.add_argument("--adapter-sha256")
    parser.add_argument("--adapter-source-handle")
    args = parser.parse_args()
    if (args.adapter_file is None) != (args.adapter_sha256 is None):
        parser.error("--adapter-file and --adapter-sha256 must be used together")
    if args.adapter_source_handle is not None and args.adapter_file is None:
        parser.error("--adapter-source-handle requires --adapter-file and --adapter-sha256")
    return run(args.adapter_module, args.adapter_class, args.adapter_file, args.adapter_sha256,
               source_handle=args.adapter_source_handle)


if __name__ == "__main__":
    raise SystemExit(main())
