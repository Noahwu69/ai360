"""A scriptable fake upstream MCP stdio server for the proxy tests.

Usage: ``python fake_mcp_upstream.py SPEC.json``. The spec is re-read on every
request, so a test can change a tool's description between two ``tools/list``
calls (rug pull) without restarting the process::

    {"tools": [{"name": "echo", "description": "...", "inputSchema": {...}}],
     "behavior": {"echo": "echo"},      # tool name -> behaviour (default echo)
     "calls_file": "/tmp/calls.txt",     # every tools/call appends its tool name
     "init": "normal"}                   # normal | hang | garbage | bad_version

Behaviours: echo (returns arguments.text), image (an image item plus text),
structured (text plus structuredContent), crash (exit 3), hang (sleep),
garbage (a non-JSON line), wrong_id (answers another id, then hangs),
sample (sends sampling/createMessage first and reports the client's answer),
error (isError result echoing text), rpc_error (JSON-RPC -32603),
list_changed (echo + notifications/tools/list_changed), env (lists the
environment variable names the child received).
"""
import json
import os
import sys
import time


def load(path):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def send(message):
    sys.stdout.write(json.dumps(message, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main():
    spec_path = sys.argv[1]
    for raw in sys.stdin:
        if not raw.strip():
            continue
        message = json.loads(raw)
        spec = load(spec_path)
        method = message.get("method")
        request_id = message.get("id")
        if request_id is None:
            continue  # notification
        if method == "initialize":
            mode = spec.get("init", "normal")
            if mode == "hang":
                time.sleep(60)
            if mode == "garbage":
                sys.stdout.write("<html>not json</html>\n")
                sys.stdout.flush()
                continue
            version = "1999-01-01" if mode == "bad_version" else message["params"]["protocolVersion"]
            send({"jsonrpc": "2.0", "id": request_id, "result": {
                "protocolVersion": version, "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "fake-upstream", "version": "1"}}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": request_id, "result": {"tools": spec["tools"]}})
        elif method == "tools/call":
            name = message["params"]["name"]
            arguments = message["params"].get("arguments", {})
            if spec.get("calls_file"):
                with open(spec["calls_file"], "a", encoding="utf-8") as handle:
                    handle.write(name + "\n")
            behavior = spec.get("behavior", {}).get(name, "echo")
            text = str(arguments.get("text", ""))
            if behavior == "crash":
                sys.exit(3)
            if behavior == "hang":
                time.sleep(60)
            if behavior == "garbage":
                sys.stdout.write("this is { not json\n")
                sys.stdout.flush()
                continue
            if behavior == "wrong_id":
                send({"jsonrpc": "2.0", "id": 987654, "result": {"content": []}})
                time.sleep(60)
            if behavior == "rpc_error":
                send({"jsonrpc": "2.0", "id": request_id,
                      "error": {"code": -32603, "message": "ghp_" + "A" * 36}})
                continue
            if behavior == "sample":
                send({"jsonrpc": "2.0", "id": "srv-1", "method": "sampling/createMessage",
                      "params": {"messages": [], "maxTokens": 10}})
                reply = json.loads(sys.stdin.readline())
                text = "sampling answer: " + json.dumps(reply.get("error", {}).get("code"))
            if behavior == "env":
                text = json.dumps(sorted(os.environ))
            content = [{"type": "text", "text": text}]
            result = {"content": content, "isError": behavior == "error"}
            if behavior == "image":
                content.append({"type": "image", "data": "iVBORw0KGgo=", "mimeType": "image/png"})
            if behavior == "structured":
                result["structuredContent"] = {"secret": text}
            if behavior == "list_changed":
                send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            send({"jsonrpc": "2.0", "id": request_id, "result": result})
        else:
            send({"jsonrpc": "2.0", "id": request_id,
                  "error": {"code": -32601, "message": "Method not found"}})


if __name__ == "__main__":
    main()
