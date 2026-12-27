"""``python -m uuaid [identifier]``: check an identifier, or list the official packages."""

from __future__ import annotations

import sys

from . import HOMEPAGE, PACKAGES, InvalidUuaid, parse


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args:
        print(f"UUAID: the trust layer for AI agents. {HOMEPAGE}")
        print("\nThis Python package parses and validates UUAID identifiers:")
        print("  python -m uuaid <identifier>")
        print("\nThe official UUAID software is on npm:")
        width = max(len(name) for name, _ in PACKAGES)
        for name, use in PACKAGES:
            print(f"  {name.ljust(width)}  {use}")
        return 0
    try:
        parsed = parse(args[0])
    except InvalidUuaid as error:
        print(f"invalid: {error}", file=sys.stderr)
        return 1
    print(f"valid ({parsed.profile}): {parsed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
