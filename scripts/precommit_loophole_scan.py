#!/usr/bin/env python3
"""pre-commit entry: map staged filenames onto loophole_scanner.py --paths.

pre-commit passes the files it wants scanned as positional arguments. The scanner
CLI scopes with --paths, so this wrapper translates one form into the other.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import loophole_scanner as ls  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    files = list(sys.argv[1:] if argv is None else argv)
    scanner_argv = ["--target", ".", "--quick", "--fail-on", "high"]
    if files:
        scanner_argv.extend(["--paths", *files])
    return ls.main(scanner_argv)


if __name__ == "__main__":
    raise SystemExit(main())
