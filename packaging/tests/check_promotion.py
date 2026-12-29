"""Evaluate a trusted qualification packet and an observed candidate without publishing."""
from pathlib import Path
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release import eligible, read


if __name__ == "__main__":
    try:
        approved, observed = map(Path, sys.argv[1:])
        targets = eligible(read(approved), read(observed))
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"Invalid qualification packet: {error}", file=sys.stderr)
        sys.exit(2)
    print(json.dumps({"eligible_targets": targets}))
    sys.exit(0 if targets else 1)
