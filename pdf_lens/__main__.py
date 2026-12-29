"""Module execution entrypoint (`python -m pdf_lens`)."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
