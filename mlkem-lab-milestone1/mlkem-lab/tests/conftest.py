"""Shared pytest fixtures. Tests marked `liboqs` are skipped when it is absent."""

from __future__ import annotations

import pytest

from reference.oqs_kem import oqs_installed

ALL_PARAMS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]


def pytest_collection_modifyitems(config, items):
    if oqs_installed():
        return
    skip = pytest.mark.skip(reason="liboqs-python not installed (docs/SETUP.md, Step 3)")
    for item in items:
        if "liboqs" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(params=ALL_PARAMS)
def oqs_kem(request):
    from reference.oqs_kem import OqsMlKem

    return OqsMlKem(request.param)
