"""A stdio MCP server that offers the real tool schemas, returns a scenario's canned results and records the calls.

agent_eval.py starts it for --via claude-code. Usage: python mock_server.py <job.json> <calls.jsonl>
"""
import json
import sys


def main():
    with open(sys.argv[1], encoding="utf-8") as f:
        job = json.load(f)
    for line in sys.stdin:
        msg = json.loads(line)
        method, params = msg.get("method"), msg.get("params") or {}
        if "id" not in msg:
            continue
        reply = {"result": {}}
        if method == "initialize":
            reply = {"result": {"protocolVersion": params["protocolVersion"], "capabilities": {"tools": {}},
                                "serverInfo": {"name": "homelab-mock", "version": "1"}}}
        elif method == "tools/list":
            reply = {"result": {"tools": job["tools"]}}
        elif method == "tools/call":
            name = params["name"]
            with open(sys.argv[2], "a", encoding="utf-8") as f:
                f.write(json.dumps({"name": name, "input": params.get("arguments") or {}}) + "\n")
            text, is_error = job["results"].get(name, job["default"])
            reply = {"result": {"content": [{"type": "text", "text": text}], "isError": is_error}}
        elif method != "ping":
            reply = {"error": {"code": -32601, "message": "not supported"}}
        print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], **reply}), flush=True)


if __name__ == "__main__":
    main()
