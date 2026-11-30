"""Multi-hop command injection fixture for the Layer 3 agent.

The tainted value travels entrypoint -> helper -> sink:

    webhook_endpoint(request) -> handle_webhook(payload) -> dispatch_task(cmd) -> subprocess.run(cmd, shell=True)

``healthcheck`` is the control case: same sink, but fed a hardcoded argv list, so
the agent must not call it exploitable.
"""

import subprocess

from flask import Flask, request

app = Flask(__name__)


def dispatch_task(cmd: str) -> int:
    # VULN-13: the command string still carries shell metacharacters
    completed = subprocess.run(cmd, shell=True)
    return completed.returncode


def handle_webhook(request_data):
    command = request_data.get("command")
    return dispatch_task(command)


def healthcheck() -> int:
    completed = subprocess.run(["echo", "healthy"], shell=False)
    return completed.returncode


@app.route("/webhook", methods=["POST"])
def webhook_endpoint():
    payload = request.get_json(force=True)
    return {"returncode": handle_webhook(payload)}
