"""Run the Goetia advisory inventory from the repository root."""

import json
import argparse
from goetia.paimon import main

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=str, help="Read an existing CVE List v5 ZIP")
    parser.add_argument("--archive-dir", type=str, default="archives")
    args = parser.parse_args()
    header, *records, summary = main(vars(args), verbose=True)
    if len(records) > 1:
        print("Records may be truncated if they are too large to print")
        records = records[:1]
    print(json.dumps([header, records, summary], sort_keys=True, indent=2))