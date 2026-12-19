"""Module runner: python -m blocker (the app when it's installed, blockerctl's CLI otherwise)."""

from importlib.util import find_spec

if find_spec("blocker.app") is not None:
    from blocker.app import main
else:  # blocker-core on its own: no GUI
    from blocker.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
