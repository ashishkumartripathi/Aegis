"""Offline-first cross-device sync.

The submodules are intentionally **not** re-exported here. ``auth`` and ``engine``
import each other's siblings, so a package-level import would close the cycle:

    backend.sync.engine -> backend.sync.auth -> backend.sync (running __init__)

Import the module you need (``from backend.sync import engine``) and this file
stays a leaf.
"""
