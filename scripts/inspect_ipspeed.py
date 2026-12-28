#!/usr/bin/env python3
"""Run an optional local visible-browser inspection of the IPSpeed listing."""
from __future__ import annotations

import argparse
import json

from src.ipspeed_browser import inspect_ipspeed_page


def main() -> int:
    parser = argparse.ArgumentParser(description="Inspect IPSpeed with a normal visible browser.")
    parser.add_argument("--url", default="https://ipspeed.info/freevpn_openvpn.php")
    parser.add_argument("--output-dir", default="inbox/ipspeed")
    parser.add_argument("--headless", action="store_true")
    parser.add_argument("--wait-for-user", action="store_true")
    args = parser.parse_args()

    result = inspect_ipspeed_page(
        url=args.url,
        output_dir=args.output_dir,
        headless=args.headless,
        wait_for_user=args.wait_for_user,
    )
    print(json.dumps(result, indent=2))
    return 0 if result["status"] == "page" else 2


if __name__ == "__main__":
    raise SystemExit(main())
