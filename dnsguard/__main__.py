"""Entry point for ``python -m dnsguard``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
