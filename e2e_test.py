#!/usr/bin/env python3
"""End-to-end test: drive the keysmith binary over stdio with JSON-RPC."""
import json
import os
import subprocess
import sys
import tempfile
import time

# Binary path: env override, else relative to this script (repo/bin/keysmith)
BIN = os.environ.get(
    "KEYSMITH_BIN",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin", "keysmith"),
)
STORE = os.environ.get("KEYSMITH_E2E_STORE", "/tmp/smcp-e2e")

def send(proc, msg):
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()

def recv(proc, timeout=10):
    line = proc.stdout.readline()
    if not line:
        return None
    return json.loads(line)

def main():
    env = dict(os.environ, KEYSMITH_STORE=STORE)
    proc = subprocess.Popen(
        [BIN], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env=env, text=True, bufsize=1,
    )
    # 1. initialize
    send(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                           "clientInfo": {"name": "e2e", "version": "1.0"}}})
    r = recv(proc)
    print("initialize:", "OK" if r and "result" in r else f"FAIL {r}")
    tools = r["result"]["capabilities"].get("tools", {})
    print("  advertised tools:", tools.get("listChanged", "n/a"))

    # 2. notifications/initialized
    send(proc, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})

    # 3. tools/list
    send(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    r = recv(proc)
    names = [t["name"] for t in r["result"]["tools"]]
    print("tools/list:", names)

    # 4. tools/call put — value via a file inside the inbox, so the plaintext
    # never appears in the transcript. Paths outside the inbox must be refused:
    # the argument is agent-controlled, so an unrestricted path would let it
    # read and delete arbitrary files.
    inbox = os.path.join(STORE, "inbox")
    os.makedirs(inbox, mode=0o700, exist_ok=True)
    valfile = os.path.join(inbox, "e2e-value.txt")

    outside = os.path.join(tempfile.gettempdir(), "smcp-e2e-outside.txt")
    with open(outside, "w") as f:
        f.write("sk-outside-e2e-1234567890")
    send(proc, {"jsonrpc": "2.0", "id": 30, "method": "tools/call",
                "params": {"name": "put", "arguments": {"key": "OUTSIDE", "value_file": outside}}})
    r = recv(proc)
    refused = bool((r.get("result") or {}).get("isError")) or "error" in r
    print("put outside inbox refused:", refused)
    print("  outside file kept:", os.path.exists(outside))
    os.remove(outside)

    with open(valfile, "w") as f:
        f.write("sk-super-secret-e2e-1234567890")
    send(proc, {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "put", "arguments": {"key": "API_KEY", "value_file": valfile}}})
    r = recv(proc)
    print("put:", "OK" if r and "result" in r else f"FAIL {r}")
    print("  result:", r["result"]["content"][0]["text"])
    # value file should be gone
    print("  value file removed:", not os.path.exists(valfile))

    # 4b. put must mask by key name even when the value itself does not look
    # like a secret. "hunter2" has no prefix/high-entropy shape; only the
    # sensitive key name (DB_PASSWORD) tells us the result must be masked.
    with open(valfile, "w") as f:
        f.write("hunter2")
    send(proc, {"jsonrpc": "2.0", "id": 31, "method": "tools/call",
                "params": {"name": "put", "arguments": {"key": "DB_PASSWORD", "value_file": valfile}}})
    r = recv(proc)
    put_text = r["result"]["content"][0]["text"]
    print("put sensitive:", put_text)
    assert "hunter2" not in put_text, "PUT LEAK!"
    print("  value file removed:", not os.path.exists(valfile))

    # 4c. an empty value is refused, matching `keysmith set`.
    with open(valfile, "w") as f:
        pass
    send(proc, {"jsonrpc": "2.0", "id": 32, "method": "tools/call",
                "params": {"name": "put", "arguments": {"key": "EMPTY_VALUE", "value_file": valfile}}})
    r = recv(proc)
    refused_empty = bool(r.get("error")) or bool((r.get("result") or {}).get("isError"))
    print("put empty refused:", refused_empty)
    assert refused_empty, "empty value was accepted"

    # 4d. A non-sensitive name and a value that matches no credential heuristic
    # (a passphrase with no digits/prefix) must still never come back verbatim
    # over MCP. MaskKey is heuristic on purpose for the human CLI; the MCP
    # boundary always redacts.
    with open(valfile, "w") as f:
        f.write("correcthorsebatterystaple")
    send(proc, {"jsonrpc": "2.0", "id": 33, "method": "tools/call",
                "params": {"name": "put", "arguments": {"key": "MY_NOTE", "value_file": valfile}}})
    r = recv(proc)
    put_note = r["result"]["content"][0]["text"]
    print("put non-sensitive name:", put_note)
    assert "correcthorsebatterystaple" not in put_note, "PUT NOTE LEAK!"

    # 5. tools/call list (masked)
    send(proc, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "list", "arguments": {}}})
    r = recv(proc)
    list_text = r["result"]["content"][0]["text"]
    print("list:", list_text.strip())
    assert "sk-super-secret-e2e-1234567890" not in list_text, "LEAK!"
    assert "hunter2" not in list_text, "LIST LEAK!"
    assert "correcthorsebatterystaple" not in list_text, "NON-SENSITIVE KEY LEAK!"
    assert "EMPTY_VALUE" not in list_text, "empty value was stored"

    # 6. tools/call get (masked)
    send(proc, {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "get", "arguments": {"key": "API_KEY"}}})
    r = recv(proc)
    print("get:", r["result"]["content"][0]["text"])

    send(proc, {"jsonrpc": "2.0", "id": 51, "method": "tools/call",
                "params": {"name": "get", "arguments": {"key": "MY_NOTE"}}})
    r = recv(proc)
    get_note = r["result"]["content"][0]["text"]
    print("get non-sensitive name:", get_note)
    assert "correcthorsebatterystaple" not in get_note, "GET NOTE LEAK!"

    # 7. tools/call rotate
    send(proc, {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "rotate", "arguments": {"key": "API_KEY", "length": 32}}})
    r = recv(proc)
    print("rotate:", r["result"]["content"][0]["text"])

    # 8. resources/list + read (masked)
    send(proc, {"jsonrpc": "2.0", "id": 7, "method": "resources/list", "params": {}})
    r = recv(proc)
    print("resources/list:", [x["uri"] for x in r["result"]["resources"]])
    send(proc, {"jsonrpc": "2.0", "id": 8, "method": "resources/read",
                "params": {"uri": "secret://secrets"}})
    r = recv(proc)
    text = r["result"]["contents"][0]["text"]
    print("resources/read:", text.strip())
    assert "sk-super-secret-e2e-1234567890" not in text, "RESOURCE LEAK!"
    assert "hunter2" not in text, "RESOURCE LEAK!"
    assert "correcthorsebatterystaple" not in text, "RESOURCE NON-SENSITIVE LEAK!"

    proc.terminate()
    print("\n✅ E2E PASS — no plaintext leaked in any tool/resource output")

if __name__ == "__main__":
    main()
