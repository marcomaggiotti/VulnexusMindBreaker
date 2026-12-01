"""Breach Lab: hands-on prompt-injection practice and defender mode."""

from .base import LabModel, LabModelError, OpenAICompatibleModel, PlayResult
from .core import MAX_MESSAGE_CHARS, AttackLibrary, Lab, LabSession, MemoryAttackLibrary
from .defender import Defender, DefenderConfig
from .levels import LEVELS, LEVELS_BY_NUMBER, Level, keeper_prompt
from .sim import SimulatedModel
from .solver import SolveResult, Solver, solve_all as solve_lab

__all__ = [
    "AttackLibrary", "Defender", "DefenderConfig", "LEVELS", "LEVELS_BY_NUMBER", "Lab",
    "LabModel", "LabModelError", "LabSession", "Level", "MAX_MESSAGE_CHARS",
    "MemoryAttackLibrary", "OpenAICompatibleModel", "PlayResult", "SimulatedModel",
    "SolveResult", "Solver", "solve_lab", "keeper_prompt",
]
