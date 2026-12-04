"""Run the Goetia advisory inventory from the repository root."""

import argparse
import json
import sys

from goetia.paimon import main as load_inventory


def main(argv: list[str] | None = None) -> int:
    """Print a batch preview and return the inventory's exit status."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", help="Read an existing CVE List v5 ZIP")
    parser.add_argument("--archive-dir", type=str, default="archives")
    args = parser.parse_args(argv)
    inventory = load_inventory(vars(args), verbose=True)
    if inventory is None:
        return 1

    header, records, summary = inventory
    if len(records) > 1:
        print("Showing the first CVE record.", file=sys.stderr)
        records = records[:1]
    print(json.dumps([header, records, summary], sort_keys=True, indent=2))
    return 2 if summary["counts"].get("nvd_errors", 0) else 0


if __name__ == "__main__":
    raise SystemExit(main())
