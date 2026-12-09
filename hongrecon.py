#!/usr/bin/env python3
"""Convenience launcher: `python3 hongrecon.py ...` == `python3 -m hongrecon ...`."""
import sys

from hongrecon.cli import main

if __name__ == "__main__":
    sys.exit(main())
