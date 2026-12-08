"""Smoke test: every workspace package is importable after `uv sync`."""

import importlib

import pytest

MODULES = [
    "odin_policy",
    "odin_evidence",
    "odin_intent",
    "odin_organizational_memory",
    "odin_coordination",
    "odin_dependency_analysis",
    "odin_semantic_change",
    "odin_verification",
    "odin_decision_drift",
    "odin_risk",
    "odin_calibration",
]


@pytest.mark.parametrize("name", MODULES)
def test_importable(name: str) -> None:
    assert importlib.import_module(name) is not None
