"""List models using an installed client and an enrolled application profile."""
import argparse
from pathlib import Path

from dissect3d_client import Client, ClientError


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("profile", type=Path)
    args = parser.parse_args()
    try:
        client = Client(args.cli, args.profile)
        page = client.discover("models")
        while True:
            for model in page["items"]:
                print(model["id"], model["support_ref"])
            if not page.get("next_cursor"):
                return
            page = client.discover("models", cursor=page["next_cursor"])
    except (ClientError, ValueError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
