"""mcp-callguard: an MCP-aware security gateway for AI agents.

Public API:

    from mcp_callguard import Firewall, Action, Verdict, Finding

    fw = Firewall.from_file("policy.yaml")
    verdict = fw.check(jsonrpc_message, direction="request",
                       server="github", session_id="run-42")

Integration surfaces:
  * ``mcp-callguard wrap -- <server-cmd>``  — stdio proxy (zero code change)
  * ``mcp-callguard serve``                 — HTTP reverse proxy + decision API
  * ``mcp_callguard.integrations``          — embed in Python agent code
"""

from .config import Policy, PolicyError, load_policy, policy_from_dict
from .firewall import Firewall
from .inspectors import Inspector, register
from .types import Action, Direction, Finding, MCPEvent, Severity, Verdict

__version__ = "0.1.0"

__all__ = [
    "Firewall",
    "Policy",
    "PolicyError",
    "load_policy",
    "policy_from_dict",
    "Action",
    "Direction",
    "Severity",
    "Finding",
    "Verdict",
    "MCPEvent",
    "Inspector",
    "register",
    "__version__",
]
