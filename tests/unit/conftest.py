"""Shared fixtures. pyproject.toml puts the toolkit on the import path."""
from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def root() -> Path:
    """The repository checkout."""
    return ROOT


@pytest.fixture
def fixtures() -> Path:
    """Synthetic sample data: documentation addresses and lab host names only."""
    return ROOT / "tests" / "fixtures"
