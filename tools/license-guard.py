#!/usr/bin/env python3
"""License guard: fail when the MITNC-1.1 clause is missing or altered.

Run locally or in CI (soft-mode technical block): the license's SPDX
identifier and the Section 2 exclusion header must be present verbatim.
"""

import sys
from pathlib import Path

REQUIRED = (
    "MIT + No Capture License (MITNC-1.1)",
    "SPDX-License-Identifier: LicenseRef-MITNC-1.1",
    "2. NO CAPTURE EXCLUSION AND RESERVATION OF RIGHTS.",
)


def main() -> int:
    text = Path(__file__).resolve().parent.parent.joinpath("LICENSE").read_text()
    missing = [marker for marker in REQUIRED if marker not in text]
    if missing:
        print("license-guard: FAILED — missing:", file=sys.stderr)
        for marker in missing:
            print(f"  {marker}", file=sys.stderr)
        return 1
    print("license-guard: MITNC-1.1 intact")
    return 0


if __name__ == "__main__":
    sys.exit(main())
