"""CI check: interrupt a real audit after its first scanner finishes, then
resume it and confirm the finished scanner is reused, not rerun.

Waits for a checkpoint in the memory database instead of a fixed delay, so
the interrupt can't land between a scanner finishing and its checkpoint.
"""

import signal
import subprocess
import sys
import time

from jarvis import config, memory

target_dir, out = sys.argv[1], sys.argv[2]
mem = memory.Memory(config.load().memory_path())
before = {r["id"] for r in mem.history(limit=200)}
proc = subprocess.Popen(["jarvis", "audit", target_dir, "--no-cache", "-o", out])
aid, deadline = None, time.monotonic() + 300
while time.monotonic() < deadline and proc.poll() is None:
    new = [r for r in mem.history(limit=20) if r["id"] not in before]
    if new:
        aid = new[0]["id"]
        if any(c["status"] == "ok" for c in mem.checkpoints(aid).values()):
            break
    time.sleep(0.2)
else:
    proc.kill()
    sys.exit("audit finished or stalled before any scanner checkpoint")
proc.send_signal(signal.SIGINT)
code = proc.wait(timeout=120)
print(f"interrupted {aid} after {sorted(mem.checkpoints(aid))}; exit code {code}")

left = subprocess.run(["docker", "ps", "-q", "--filter", "label=jarvis=1"],
                      capture_output=True, text=True).stdout.split()
if left:
    sys.exit(f"containers left running: {left}")
row = mem.get(aid)
if row["state"] != "interrupted":
    sys.exit(f"expected state interrupted, found {row['state']}")

res = subprocess.run(["jarvis", "resume", aid], capture_output=True, text=True)
print(res.stdout[-3000:], res.stderr[-1000:])
if res.returncode not in (0, 4):
    sys.exit(f"resume failed with exit code {res.returncode}")
if "reused from the interrupted run" not in res.stdout:
    sys.exit("resume did not reuse the finished scanner")
if mem.get(aid)["state"] not in ("complete", "incomplete"):
    sys.exit(f"resumed assessment ended {mem.get(aid)['state']}")
print("interrupt and resume check passed")
