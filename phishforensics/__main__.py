import os
import sys

if __package__:
    from .cli import main
else:
    # Support running the package directory directly, e.g. ``python phishforensics``.
    # The documented invocation ``python -m phishforensics`` takes the branch above.
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from phishforensics.cli import main

if __name__ == "__main__":
    sys.exit(main())