"""Rhyax engine — detect and neutralize Claude client telemetry.

The user tool: thin, offline-first, standard library only. It consumes the compiled
rule artifact and never touches the register repo or the network except for rule
updates.
"""

__version__ = "0.1.0"
