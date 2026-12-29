"""HTTP mode: reverse proxy against a mock upstream + the decision API."""

import json

import httpx
import pytest
from starlette.testclient import TestClient

import fake_server
from mcp_callguard import Firewall
from mcp_callguard.proxy.http import create_app

POLICY = {
    "mode": "enforce",
    "servers": {"fake": {"tools": {"deny": ["delete_*"]}, "filter_tools": True}},
    "inspectors": {
        "secrets": {"enabled": True, "action": "redact"},
        "prompt_injection": {"enabled": True, "action": "deny"},
    },
    "approvals": {"provider": "auto", "approve": False},
    "audit": {"enabled": False},
}


def upstream_handler(request: httpx.Request) -> httpx.Response:
    """Mock upstream that reuses the fake server's JSON-RPC logic."""
    message = json.loads(request.content)
    reply = fake_server.handle(message)
    return httpx.Response(200, json=reply)


def sse_upstream_handler(request: httpx.Request) -> httpx.Response:
    """Upstream that answers a POST over SSE (streamable HTTP style)."""
    message = json.loads(request.content)
    reply = fake_server.handle(message)
    body = f"event: message\ndata: {json.dumps(reply)}\n\n"
    return httpx.Response(200, content=body.encode(),
                          headers={"content-type": "text/event-stream"})


@pytest.fixture
def client() -> TestClient:
    fw = Firewall(POLICY)
    app = create_app(fw, {"fake": "http://upstream/mcp"},
                     transport=httpx.MockTransport(upstream_handler))
    return TestClient(app)


def rpc(method: str, params: dict | None = None, msg_id: int = 1) -> dict:
    message: dict = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        message["params"] = params
    return message


HEADERS = {"Mcp-Session-Id": "http-e2e"}


def test_health(client):
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json()["routes"] == ["fake"]


def test_unknown_route_404(client):
    response = client.post("/mcp/nope", json=rpc("ping"), headers=HEADERS)
    assert response.status_code == 404


def test_allowed_call_proxied(client):
    response = client.post("/mcp/fake",
                           json=rpc("tools/call", {"name": "echo", "arguments": {"text": "hi"}}),
                           headers=HEADERS)
    assert response.status_code == 200
    assert response.json()["result"]["content"][0]["text"] == "hi"


def test_denied_tool_http200_with_rejection_header(client):
    response = client.post("/mcp/fake",
                           json=rpc("tools/call", {"name": "delete_everything", "arguments": {}}),
                           headers=HEADERS)
    # ferrum-gateway convention: HTTP 200, failure in the JSON-RPC body
    assert response.status_code == 200
    body = response.json()
    assert body["result"]["isError"] is True
    assert "x-mcp-callguard-rejection" in response.headers


def test_batch_rejected(client):
    response = client.post("/mcp/fake", json=[rpc("ping"), rpc("ping", msg_id=2)],
                           headers=HEADERS)
    assert response.json()["error"]["code"] == -32600


def test_tools_list_filtered(client):
    response = client.post("/mcp/fake", json=rpc("tools/list"), headers=HEADERS)
    names = [t["name"] for t in response.json()["result"]["tools"]]
    assert "delete_everything" not in names and "echo" in names


def test_response_secret_redacted(client):
    response = client.post("/mcp/fake",
                           json=rpc("tools/call", {"name": "leak_secret", "arguments": {}}),
                           headers=HEADERS)
    text = response.json()["result"]["content"][0]["text"]
    assert "AKIA" not in text and "[REDACTED" in text


def test_sse_response_inspected():
    fw = Firewall(POLICY)
    app = create_app(fw, {"fake": "http://upstream/mcp"},
                     transport=httpx.MockTransport(sse_upstream_handler))
    test_client = TestClient(app)
    response = test_client.post(
        "/mcp/fake",
        json=rpc("tools/call", {"name": "leak_secret", "arguments": {}}),
        headers=HEADERS,
    )
    assert response.headers["content-type"].startswith("text/event-stream")
    assert "AKIA" not in response.text
    assert "[REDACTED" in response.text


# -- decision API ---------------------------------------------------------
def test_decide_allow(client):
    response = client.post("/v1/decide", json={
        "message": rpc("tools/call", {"name": "echo", "arguments": {"text": "x"}}),
        "direction": "request", "server": "fake", "session_id": "d1",
    })
    body = response.json()
    assert body["allowed"] is True and body["action"] == "allow"


def test_decide_deny_with_findings(client):
    response = client.post("/v1/decide", json={
        "message": rpc("tools/call", {"name": "delete_everything", "arguments": {}}),
        "direction": "request", "server": "fake", "session_id": "d1",
    })
    body = response.json()
    assert body["allowed"] is False and body["action"] == "deny"
    assert body["findings"][0]["category"] == "tool_policy"


def test_decide_returns_transformed_message(client):
    response = client.post("/v1/decide", json={
        "message": {"jsonrpc": "2.0", "id": 9,
                    "result": {"content": [{"type": "text",
                                            "text": "AKIAIOSFODNN7EXAMPLE"}]}},
        "direction": "response", "server": "fake", "session_id": "d1",
        "method": "tools/call", "tool": "leak_secret",
    })
    body = response.json()
    assert body["action"] == "redact"
    assert "AKIA" not in json.dumps(body["transformed_message"])


def test_decide_malformed_400(client):
    assert client.post("/v1/decide", json={"nope": 1}).status_code == 400


def test_events_sink(client):
    response = client.post("/v1/events", json={"events": [
        {"kind": "ToolCallFinished", "tool": "echo"},
        {"kind": "BudgetDecision", "allowed": True},
    ]})
    assert response.json()["accepted"] == 2
