"""Runs one intelfeed python node's code against one message.

Reads {"code": str, "msg": dict} as JSON on stdin. The code is the body of
``def handler(msg):`` and returns the message to send, or None to send
nothing. Writes one JSON object to stdout: {"msg": ..., "logs": str} on
success, {"error": str, "traceback": str, "logs": str} when the code
raises or returns something that is not a dict or None. Anything the code prints goes to
"logs", so it can never corrupt the result.
"""

import ast
import contextlib
import io
import json
import re
import sys
import traceback


def _handler_module(code: str) -> ast.Module:
    """``def handler(msg):`` with the node's code as its body.

    Built from the syntax tree, not by indenting text, so line numbers in a
    traceback are the node's own code lines.
    """
    body = ast.parse(code, "<python node>").body or [ast.Pass()]
    handler = ast.parse("def handler(msg):\n    pass").body[0]
    handler.body = body
    module = ast.Module(body=[handler], type_ignores=[])
    return ast.fix_missing_locations(module)


def main() -> None:
    request = json.load(sys.stdin)
    code = request.get("code") or "return msg"
    msg = request.get("msg") or {}
    logs = io.StringIO()
    try:
        scope: dict = {"__name__": "intelfeed_python"}
        with contextlib.redirect_stdout(logs), contextlib.redirect_stderr(logs):
            exec(compile(_handler_module(code), "<python node>", "exec"), scope)
            result = scope["handler"](msg)
        if result is not None and not isinstance(result, dict):
            raise TypeError(f"the code must return msg (a dict) or None, not {type(result).__name__}")
        out = {"msg": result, "logs": logs.getvalue()}
        text = json.dumps(out, default=str)
    except Exception:
        tb = traceback.format_exc()
        error = tb.strip().splitlines()[-1]
        # The last line of the node's own code the error passed through.
        lines = re.findall(r'File "<python node>", line (\d+)', tb)
        if lines:
            error += f" (line {lines[-1]})"
        text = json.dumps({"error": error, "traceback": tb, "logs": logs.getvalue()})
    sys.stdout.write(text)


if __name__ == "__main__":
    main()
