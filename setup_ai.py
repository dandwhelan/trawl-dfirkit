#!/usr/bin/env python3
"""Sets up a model on this computer for the AI review, and starts it: python3 setup_ai.py. See backend/setup_ai.py."""
import sys

if sys.version_info < (3, 9):
    sys.exit("Trawl needs Python 3.9 or later.")

from backend.setup_ai import main

if __name__ == "__main__":
    raise SystemExit(main())
