#!/usr/bin/env python3
"""Update the domain-count badge in README.md from stats.json."""
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
README = REPO / "README.md"


def main() -> int:
    total = json.loads((REPO / "stats.json").read_text(encoding="utf-8"))["total"]
    count = f"{total:,}"
    text = README.read_text(encoding="utf-8")

    # shield badge: domains-<count>-crimson, count URL-encoded (commas -> %2C)
    badge_re = re.compile(r"(badge/domains-)[0-9,%2C.-]+(-crimson)")
    encoded = count.replace(",", "%2C")
    new_text, n = badge_re.subn(rf"\g<1>{encoded}-crimson", text)
    if n == 0:
        print("README badge not found — nothing updated")
        return 0
    if new_text == text:
        print("README badge already up to date")
        return 0
    README.write_text(new_text, encoding="utf-8")
    print(f"README badge updated: {count}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
