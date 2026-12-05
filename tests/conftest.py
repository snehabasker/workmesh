from __future__ import annotations

import copy
import os

import pytest

os.environ.setdefault("OTEL_INSTRUMENTATION_A2A_SDK_ENABLED", "false")
os.environ.pop("WORKMESH_LLM", None)  # unit tests never call a real model

from workmesh.synth.generate import generate

ALL_SCOPES = ["hr.directory.read", "hr.comp.read", "timeoff.read", "expenses.read",
              "expenses.approve"]


@pytest.fixture(scope="session")
def _dataset() -> dict:
    return generate(seed=7, n_employees=200)


@pytest.fixture
def dataset(_dataset) -> dict:
    """A fresh copy per test: approvals mutate tenant state."""
    return copy.deepcopy(_dataset)


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"
