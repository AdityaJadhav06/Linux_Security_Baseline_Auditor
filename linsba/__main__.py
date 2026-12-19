"""Support running the CLI with ``python -m linsba``."""

import sys

from linsba.cli import main

if __name__ == "__main__":
    sys.exit(main())
