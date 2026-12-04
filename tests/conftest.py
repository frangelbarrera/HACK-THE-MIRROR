"""Shared fixtures: repo paths, example twins, knowledge base."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

import pytest

if TYPE_CHECKING:
    from engine.kb import KnowledgeBase

REPO_ROOT = Path(__file__).resolve().parent.parent
LABS_DIR = REPO_ROOT / "twin" / "labs"
KNOWLEDGE_DIR = REPO_ROOT / "knowledge"

WATER_LAB = LABS_DIR / "water_treatment_lab.yaml"
SUBSTATION_LAB = LABS_DIR / "power_substation_lab.yaml"
MINIMAL_LAB = LABS_DIR / "minimal_lab.yaml"


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def knowledge() -> KnowledgeBase:
    from engine.kb import KnowledgeBase

    return KnowledgeBase.load(KNOWLEDGE_DIR)


@pytest.fixture()
def water_twin():
    from twin.adapters.yaml_loader import load_twin

    return load_twin(WATER_LAB)


@pytest.fixture()
def substation_twin():
    from twin.adapters.yaml_loader import load_twin

    return load_twin(SUBSTATION_LAB)


@pytest.fixture()
def minimal_twin():
    from twin.adapters.yaml_loader import load_twin

    return load_twin(MINIMAL_LAB)
