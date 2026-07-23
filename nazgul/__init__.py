"""nazgul — deterministic safety kernel (R0 / milestone 0A).

Pure schemas + policy. No subprocess, no network, no LLM. This layer is the
authority boundary every later agent operates *inside* (see the approved plan,
parts C/D/F). The governing principle:

    Agents decide what to investigate and propose.
    Deterministic code decides what may execute.

Nothing in this package launches a tool, opens a socket, or calls a model.
"""

__all__ = ["taint", "schemas", "capability", "policy"]
__version__ = "0.0.1"
