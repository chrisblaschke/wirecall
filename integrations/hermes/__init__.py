"""wirecall skill for Hermes Agent (wirecall 0.3.0, MIT License).

Load only when the user explicitly asks to use wirecall.

This plugin registers one bundled skill. It makes no network requests,
sends no telemetry and never updates itself.
"""

from pathlib import Path

WIRECALL_VERSION = "0.3.0"
_SKILL = Path(__file__).parent / "skills" / "wirecall" / "SKILL.md"


def register(ctx):
    """Register the wirecall skill. Load only when the user explicitly asks to use wirecall."""
    if _SKILL.is_file():
        ctx.register_skill("wirecall", _SKILL)
