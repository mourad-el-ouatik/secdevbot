import json
import subprocess
import time
import uuid

def _docker(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=30)

def smoke_test(image: str, stable_s: int = 15, max_s: int = 90) -> bool:
    name = f"secdevbot-{uuid.uuid4().hex[:8]}"
    try:
        if _docker("run", "-d", "--network", "none", "--name", name, image).returncode:
            return False
        start = time.time()
        while time.time() - start < max_s:
            time.sleep(2)
            state = json.loads(_docker("inspect", "-f", "{{json .State}}", name).stdout)
            if not state["Running"]:
                print(_docker("logs", "--tail", "20", name).stdout)
                return state["ExitCode"] == 0
            health = state.get("Health", {}).get("Status")
            if health == "unhealthy":
                break
            if health == "healthy" or (health is None and time.time() - start >= stable_s):
                print(f"Conteneur démarré (healthcheck : {health or 'absent'})")
                return True
        logs = _docker("logs", "--tail", "20", name)
        print(logs.stdout + logs.stderr)
        return False
    finally:
        _docker("rm", "-f", name)
