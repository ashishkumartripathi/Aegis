import subprocess

def dispatch_task(cmd):
    return subprocess.run(cmd, shell=True)

def handle_webhook(request_data):
    command = request_data.get("command")
    return dispatch_task(command)
