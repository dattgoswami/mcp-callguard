"""Importing this module registers every built-in inspector.

Order matters: content *transformers* (secrets, pii, prompt_injection's
hidden-character stripping) are registered first so later detectors see
already-redacted text, and behavioral gates run last.
"""

from . import secrets  # noqa: F401
from . import pii  # noqa: F401
from . import prompt_injection  # noqa: F401
from . import tool_integrity  # noqa: F401
from . import filesystem  # noqa: F401
from . import egress  # noqa: F401
from . import limits  # noqa: F401
from . import rate_limit  # noqa: F401
from . import taint  # noqa: F401
