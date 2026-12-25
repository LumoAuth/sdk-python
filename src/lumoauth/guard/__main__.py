"""``python -m lumoauth.guard``: set-up, status, self-test, lock."""

import sys

from .setup import main

if __name__ == "__main__":
    sys.exit(main())
