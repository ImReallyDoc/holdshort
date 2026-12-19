"""Belay was renamed Holdshort in 0.10.0.

This package is only a forwarding address. Apps that Belay was added to before the rename still start
`python -m belay hook ...` and `python -m belay run ...`; those must keep working, because a check that
fails to start lets the action through. `holdshort wrap` rewrites them to the new name.
"""
from holdshort import __version__  # noqa: F401
