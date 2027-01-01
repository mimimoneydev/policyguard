"""Choreograph and screen-record the full PolicyGuard demo at 1920x1080."""
import json
import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"
ENV = os.environ.copy()
ENV["PATH"] = str(ROOT / ".video-tools") + os.pathsep + ENV["PATH"]
DUR = {s["name"]: s["duration"] for s in json.loads((DEMO / "audio/durations.json").read_text())}

PRE_ROLL = 1.5
INTRO_DURATION = round(DUR["intro"] + 0.6, 2)
OUTRO_DURATION = round(DUR["outro"] + 0.6, 2)
timeline = {}
T0 = None


def ab(*args, capture=False):
    return subprocess.run(["agent-browser", *args], env=ENV,
                          capture_output=capture, text=capture, check=False)


def now():
    return round(time.monotonic() - T0, 2)


def mark(name):
    timeline[name] = now()
    print(f"  {name:12s} t={now():6.2f}s", flush=True)


def hold(name, extra=0.6):
    mark(name)
    time.sleep(DUR[name] + extra)


def click(sel):
    ab("click", sel)


ab("close", "--all")
ab("open", "http://localhost:3001")
ab("set", "viewport", "1920", "1080")
time.sleep(2.5)

print("Starting full HD recording…", flush=True)
result = ab("record", "start", str(DEMO / "raw-demo.mp4"), "--fps", "30", capture=True)
print(result.stdout.strip(), flush=True)
T0 = time.monotonic()

# 1 · Hero / discovery — narration: discovery
hold("discovery", 1.0)

# 2 · Spec lint inspector
click("[data-tab=lint]")
hold("lint", 1.0)

# 3 · Scenario 1 run — inventory, quote, freight, policy
click("[data-scenario=happy]")
click("#run-btn")
hold("scenario1", 0.5)

# 4 · HITL consent card stays on screen
hold("consent", 0.5)

# 5 · Approve and cross-origin commit
click("#consent-approve")
hold("commit", 1.0)

# 6 · Signed audit receipt
click("[data-tab=receipt]")
hold("receipt", 1.0)

# 7 · Supplier storefront with persisted allocation
ab("open", "http://localhost:3002")
time.sleep(1.5)
hold("supplier", 0.8)

# 8 · Freight storefront with booked waybill
ab("open", "http://localhost:3003")
time.sleep(1.5)
hold("freight", 0.8)

# 9 · Scenario 2 — budget breach
ab("open", "http://localhost:3001")
time.sleep(2.0)
click("#reset-btn")
click("[data-scenario=breach]")
click("#run-btn")
hold("breach", 1.0)

# 10 · Scenario 3 — prompt injection
click("#reset-btn")
click("[data-scenario=injection]")
click("#run-btn")
hold("injection", 0.5)
click("#consent-reject")
time.sleep(0.8)

# 11 · Wire trace proving slydata isolation
click("[data-tab=wire]")
hold("wire", 1.0)

# Closing hero shot
click("#reset-btn")
time.sleep(2.0)

ab("record", "stop")
DEMO_TIMELINE = round(now(), 2)

# Convert demo-relative marks into final-video absolute timestamps.
final_timeline = {
    "intro": {"start": 0.0, "duration": INTRO_DURATION},
}
for name, t in timeline.items():
    final_timeline[name] = {"start": round(t + INTRO_DURATION, 2), "duration": DUR[name]}
final_timeline["outro"] = {
    "start": round(DEMO_TIMELINE + INTRO_DURATION, 2),
    "duration": OUTRO_DURATION,
}
(DEMO / "timeline.json").write_text(json.dumps({
    "intro_duration": INTRO_DURATION,
    "outro_duration": OUTRO_DURATION,
    "demo_duration": DEMO_TIMELINE,
    "segments": final_timeline,
}, indent=2))

print(f"\nRecording complete: {DEMO_TIMELINE}s demo + "
      f"{INTRO_DURATION}s intro + {OUTRO_DURATION}s outro = "
      f"{round(DEMO_TIMELINE + INTRO_DURATION + OUTRO_DURATION, 2)}s", flush=True)
