"""Allow execution via `python -m ragshield`."""

from ragshield.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
