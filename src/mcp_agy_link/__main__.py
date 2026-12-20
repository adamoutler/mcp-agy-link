"""Module entry point for ``python3 -P -s -m mcp_agy_link``."""

from __future__ import annotations

import sys

from mcp_agy_link.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
