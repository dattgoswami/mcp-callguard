import json

from mcp_callguard import jsonrpc


def test_parse_and_dump_roundtrip():
    msg = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    line = jsonrpc.dump_line(msg)
    assert line.endswith(b"\n")
    assert jsonrpc.parse_line(line) == msg


def test_parse_rejects_garbage():
    assert jsonrpc.parse_line(b"not json\n") is None
    assert jsonrpc.parse_line(b"") is None
    assert jsonrpc.parse_line(b"[1,2,3]\n") is None  # non-dict


def test_classification():
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}
    notification = {"jsonrpc": "2.0", "method": "notifications/progress"}
    response = {"jsonrpc": "2.0", "id": 1, "result": {}}
    error = {"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": "x"}}
    assert jsonrpc.is_request(request) and not jsonrpc.is_response(request)
    assert jsonrpc.is_notification(notification)
    assert jsonrpc.is_response(response)
    assert jsonrpc.is_response(error)


def test_tool_name_extraction():
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": "get_issue", "arguments": {}}}
    assert jsonrpc.tool_name_of(msg) == "get_issue"
    assert jsonrpc.tool_name_of({"method": "tools/list"}) is None


def test_blocked_tool_response_shape():
    reply = jsonrpc.blocked_tool_response(7, "nope")
    assert reply["id"] == 7
    assert reply["result"]["isError"] is True
    assert "nope" in reply["result"]["content"][0]["text"]


def test_error_response_uses_ferrum_codes():
    reply = jsonrpc.error_response(1, "denied")
    assert reply["error"]["code"] == jsonrpc.CODE_POLICY_DENIED == -32001


def test_iter_strings_paths():
    payload = {"a": "x", "b": {"c": ["y", {"d": "z"}]}, "n": 5}
    found = dict(jsonrpc.iter_strings(payload))
    assert found == {"a": "x", "b.c[0]": "y", "b.c[1].d": "z"}


def test_map_strings_replaces_by_path():
    payload = {"a": "x", "b": ["y"]}
    out = jsonrpc.map_strings(payload, lambda p, s: s.upper() if p == "b[0]" else s)
    assert out == {"a": "x", "b": ["Y"]}
    assert payload == {"a": "x", "b": ["y"]}  # original untouched
    json.dumps(out)
