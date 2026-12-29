"""mcp-callguard command line.

    mcp-callguard init                          write a starter policy
    mcp-callguard check  --policy p.yaml        validate a policy
    mcp-callguard wrap   --policy p.yaml -- CMD wrap a stdio MCP server
    mcp-callguard serve  --policy p.yaml --route github=http://host/mcp
    mcp-callguard simulate --policy p.yaml --direction request msg.json
    mcp-callguard audit  tail|summary
    mcp-callguard inspectors                    list available inspectors
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import sys
from collections import Counter
from pathlib import Path

from . import __version__
from ._json_profiles import JSON_PROFILES
from .audit import DEFAULT_AUDIT_DIR
from .config import PolicyError, load_policy
from .firewall import Firewall

PROFILES = {
    "monitor": """\
# mcp-callguard policy — monitor profile
# Logs everything, blocks nothing. Start here: run your agent, then
# `mcp-callguard audit summary` to see what enforce mode WOULD have done.
version: 1
mode: monitor
default_tool_action: allow

inspectors:
  secrets: {enabled: true}
  pii: {enabled: true}
  prompt_injection: {enabled: true, sensitivity: high}
  tool_integrity: {enabled: true}
  filesystem: {enabled: true}
  egress: {enabled: true}
  limits: {enabled: true}
  taint: {enabled: true}

audit:
  path: ~/.mcp-callguard/audit.jsonl
""",
    "balanced": """\
# mcp-callguard policy — balanced profile
# Redacts secrets/PII, blocks high-confidence injection and integrity
# attacks, gates dangerous tools behind approval once the session has seen
# untrusted content. Sensible default for most agent teams.
version: 1
mode: enforce
default_tool_action: allow

servers:
  default:
    tools:
      deny: []          # e.g. ["delete_*", "drop_*"]
      approve: []       # e.g. ["send_*", "create_pull_request"]
    filter_tools: true

inspectors:
  secrets: {enabled: true, action: redact}
  pii: {enabled: true, action: redact, entities: [email, ssn, credit_card]}
  prompt_injection: {enabled: true, action: deny, sensitivity: medium}
  tool_integrity: {enabled: true, action: deny}
  filesystem: {enabled: true, action: deny}
  egress: {enabled: true, action: deny, block_private_ips: true}
  limits: {enabled: true}
  taint: {enabled: true, action: require_approval}
  rate_limit: {enabled: false}   # opt in: {per_tool: "30/minute"}

approvals:
  provider: cli          # cli | webhook | auto
  timeout_seconds: 120
  remember_seconds: 300

audit:
  path: ~/.mcp-callguard/audit.jsonl
""",
    "strict": """\
# mcp-callguard policy — strict profile (zero trust)
# Every tool must be explicitly allowed; everything else denied. Use for
# production agents with a known, fixed tool surface.
version: 1
mode: enforce
default_tool_action: deny

servers:
  default:
    tools:
      allow: ["get_*", "list_*", "search_*", "read_*"]
      approve: ["create_*", "update_*", "write_*", "send_*"]
      deny: ["delete_*", "drop_*", "*admin*"]
    filter_tools: true
    arg_rules: []

inspectors:
  secrets: {enabled: true, action: deny}
  pii: {enabled: true, action: redact, entities: [email, ssn, credit_card, phone]}
  prompt_injection: {enabled: true, action: deny, sensitivity: high}
  tool_integrity: {enabled: true, action: deny}
  filesystem: {enabled: true, action: deny}
  egress:
    enabled: true
    action: deny
    block_private_ips: true
    allow_domains: []    # add your API domains, empty = any public domain
  limits:
    enabled: true
    max_request_bytes: 262144
    max_response_bytes: 1048576
  taint: {enabled: true, action: deny}
  rate_limit:
    enabled: true
    per_tool: "30/minute"
    per_session: "300/hour"

approvals:
  provider: webhook
  webhook_url: "http://localhost:9000/approve"   # replace with your endpoint
  timeout_seconds: 120

audit:
  path: ~/.mcp-callguard/audit.jsonl
""",
}


def _load_firewall(policy_path: str | None) -> Firewall:
    if policy_path:
        return Firewall.from_file(policy_path)
    print("mcp-callguard: no --policy given; using built-in defaults (enforce mode)", file=sys.stderr)
    return Firewall()


# ----------------------------------------------------------------------
def cmd_init(args: argparse.Namespace) -> int:
    has_yaml = importlib.util.find_spec("yaml") is not None
    # The core has no dependencies, so without pyyaml the default is a JSON
    # policy: whatever `init` writes, `check` and `wrap` must be able to read.
    out = Path(args.out or ("mcp-callguard.yaml" if has_yaml else "mcp-callguard.json"))
    if out.suffix not in (".yaml", ".yml", ".json"):
        print(f"unsupported policy format {out.suffix!r} (use .yaml, .yml, or .json)", file=sys.stderr)
        return 1
    if out.exists() and not args.force:
        print(f"refusing to overwrite {out} (use --force)", file=sys.stderr)
        return 1
    if out.suffix == ".json":
        text = json.dumps(JSON_PROFILES[args.profile], indent=2) + "\n"
    else:
        text = PROFILES[args.profile]
    out.write_text(text, encoding="utf-8")
    print(f"wrote {args.profile} policy to {out}")
    if out.suffix != ".json" and not has_yaml:
        print("note: reading a YAML policy needs pyyaml: pip install 'mcp-callguard[yaml]'", file=sys.stderr)
    print(f"validate with: mcp-callguard check --policy {out}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
        from .inspectors import create_inspectors

        inspectors = create_inspectors(policy.inspectors)
    except (PolicyError, ValueError) as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        return 1
    print(f"OK: {args.policy}")
    print(f"  mode: {policy.mode}")
    print(f"  default_tool_action: {policy.default_tool_action.value}")
    print(f"  servers: {sorted(policy.servers) or '(default only)'}")
    print(f"  inspectors: {', '.join(i.name for i in inspectors)}")
    approvals = policy.approvals.get("provider", "auto")
    print(f"  approvals: {approvals}")
    return 0


def cmd_wrap(args: argparse.Namespace) -> int:
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("wrap: missing wrapped server command (use: wrap [opts] -- cmd args...)", file=sys.stderr)
        return 2
    firewall = _load_firewall(args.policy)
    # stdout belongs to the protocol; force audit to a file if it was stderr-bound
    from .proxy.stdio import run_stdio_proxy

    return asyncio.run(
        run_stdio_proxy(
            firewall,
            command,
            server_name=args.server,
            session_id=args.session,
            on_deny=args.on_deny,
        )
    )


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        from .proxy.http import create_app
        import uvicorn
    except ImportError:
        print("serve needs the http extra: pip install -e '.[http]' from a source checkout", file=sys.stderr)
        return 1
    routes: dict[str, str] = {}
    for spec in args.route or []:
        name, _, url = spec.partition("=")
        if not url:
            print(f"bad --route {spec!r} (expected name=http://host:port/mcp)", file=sys.stderr)
            return 2
        routes[name] = url
    if not routes:
        print("serve requires at least one --route name=url", file=sys.stderr)
        return 2
    firewall = _load_firewall(args.policy)
    app = create_app(firewall, routes, timeout_seconds=args.timeout)
    host, _, port = args.listen.rpartition(":")
    uvicorn.run(app, host=host or "127.0.0.1", port=int(port), log_level="info")
    return 0


def cmd_simulate(args: argparse.Namespace) -> int:
    firewall = _load_firewall(args.policy)
    raw = Path(args.message).read_text() if args.message != "-" else sys.stdin.read()
    message = json.loads(raw)
    verdict = firewall.check(
        message,
        direction=args.direction,
        server=args.server,
        session_id=args.session,
    )
    print(json.dumps(
        {**verdict.to_dict(), "transformed_message": verdict.transformed_message},
        indent=2, ensure_ascii=False,
    ))
    return 0 if verdict.allowed else 3


def _audit_path(args: argparse.Namespace) -> Path:
    return Path(args.path).expanduser() if args.path else DEFAULT_AUDIT_DIR / "audit.jsonl"


def cmd_audit(args: argparse.Namespace) -> int:
    path = _audit_path(args)
    if not path.exists():
        print(f"no audit log at {path}", file=sys.stderr)
        return 1
    lines = path.read_text(encoding="utf-8").splitlines()
    if args.audit_cmd == "tail":
        for line in lines[-args.n:]:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            verdict = entry.get("verdict", {})
            findings = verdict.get("findings", [])
            summary = "; ".join(f.get("message", "") for f in findings[:2])
            print(f"{entry.get('ts', '?')}  {verdict.get('action', '?'):>16}  "
                  f"{entry.get('direction', '?'):>8}  {entry.get('server', '?')}:"
                  f"{entry.get('tool') or entry.get('method') or '-'}  {summary}")
        return 0
    # summary
    actions: Counter[str] = Counter()
    categories: Counter[str] = Counter()
    tools: Counter[str] = Counter()
    for line in lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        verdict = entry.get("verdict", {})
        actions[verdict.get("action", "?")] += 1
        for finding in verdict.get("findings", []):
            categories[f"{finding.get('inspector')}:{finding.get('category')}"] += 1
        if verdict.get("action") not in ("allow", None):
            tools[f"{entry.get('server')}:{entry.get('tool') or entry.get('method')}"] += 1
    print(f"audit log: {path} ({len(lines)} entries)\n")
    print("verdicts:")
    for action, count in actions.most_common():
        print(f"  {action:>18}  {count}")
    if categories:
        print("\nfindings by inspector:category:")
        for cat, count in categories.most_common(20):
            print(f"  {cat:>40}  {count}")
    if tools:
        print("\nflagged tools:")
        for tool, count in tools.most_common(20):
            print(f"  {tool:>40}  {count}")
    return 0


def cmd_inspectors(args: argparse.Namespace) -> int:
    from .inspectors import available_inspectors

    for name, cls in sorted(available_inspectors().items()):
        doc = (cls.__doc__ or "").strip().splitlines()[0]
        default = "on " if cls.default_enabled else "off"
        print(f"  {name:>18}  [{default}]  {doc}")
    return 0


# ----------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-callguard",
        description="MCP firewall / agent security gateway",
    )
    parser.add_argument("--version", action="version", version=f"mcp-callguard {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("init", help="write a starter policy file")
    p.add_argument("--out", help="policy file to write; .json or .yaml "
                   "(default: mcp-callguard.yaml, or .json when pyyaml is not installed)")
    p.add_argument("--profile", choices=sorted(PROFILES), default="balanced")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("check", help="validate a policy file")
    p.add_argument("--policy", required=True)
    p.set_defaults(fn=cmd_check)

    p = sub.add_parser("wrap", help="wrap a stdio MCP server (use: wrap [opts] -- cmd args...)")
    p.add_argument("--policy")
    p.add_argument("--server", default="default", help="logical server name in the policy")
    p.add_argument("--session", default="stdio", help="session id for audit/state")
    p.add_argument("--on-deny", choices=["tool_error", "error"], default="tool_error")
    p.add_argument("command", nargs=argparse.REMAINDER, help="-- then the real server command")
    p.set_defaults(fn=cmd_wrap)

    p = sub.add_parser("serve", help="HTTP reverse proxy + decision API")
    p.add_argument("--policy")
    p.add_argument("--route", action="append", metavar="NAME=URL",
                   help="logical server -> upstream MCP endpoint (repeatable)")
    p.add_argument("--listen", default="127.0.0.1:8848")
    p.add_argument("--timeout", type=float, default=60.0)
    p.set_defaults(fn=cmd_serve)

    p = sub.add_parser("simulate", help="evaluate one JSON-RPC message against a policy")
    p.add_argument("--policy")
    p.add_argument("--direction", choices=["request", "response"], default="request")
    p.add_argument("--server", default="default")
    p.add_argument("--session", default="simulate")
    p.add_argument("message", help="path to JSON file, or - for stdin")
    p.set_defaults(fn=cmd_simulate)

    p = sub.add_parser("audit", help="inspect the audit log")
    p.add_argument("audit_cmd", choices=["tail", "summary"])
    p.add_argument("--path", help="audit log path (default ~/.mcp-callguard/audit.jsonl)")
    p.add_argument("-n", type=int, default=20, help="lines for tail")
    p.set_defaults(fn=cmd_audit)

    p = sub.add_parser("inspectors", help="list available inspectors")
    p.set_defaults(fn=cmd_inspectors)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
