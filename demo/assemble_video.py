"""Assemble intro + recorded demo + outro with timed male narration into a 1080p film."""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "demo"
FFMPEG = ROOT / ".video-tools" / "ffmpeg"
TL = json.loads((DEMO / "timeline.json").read_text())
SEGS = json.loads((DEMO / "audio/durations.json").read_text())
TOTAL = round(TL["intro_duration"] + TL["demo_duration"] + TL["outro_duration"], 2)

cmd = [str(FFMPEG), "-y", "-loglevel", "warning", "-stats"]
cmd += ["-loop", "1", "-t", str(TL["intro_duration"]), "-i", str(DEMO / "intro.png")]
cmd += ["-i", str(DEMO / "raw-demo.mp4")]
cmd += ["-loop", "1", "-t", str(TL["outro_duration"]), "-i", str(DEMO / "outro.png")]
cmd += ["-f", "lavfi", "-t", str(TOTAL), "-i", "anullsrc=r=48000:cl=stereo"]
for seg in SEGS:
    cmd += ["-i", seg["file"]]

filters = []
filters.append(
    "[0:v]scale=1920:1080,fps=30,format=yuv420p,"
    f"fade=t=out:st={TL['intro_duration']-0.5:.2f}:d=0.5[v0]"
)
filters.append(
    "[1:v]scale=1920:1080,fps=30,format=yuv420p,"
    f"fade=t=in:st=0:d=0.5,fade=t=out:st={TL['demo_duration']-0.5:.2f}:d=0.5[v1]"
)
filters.append(
    "[2:v]scale=1920:1080,fps=30,format=yuv420p,"
    f"fade=t=in:st=0:d=0.5,fade=t=out:st={TL['outro_duration']-0.5:.2f}:d=0.5[v2]"
)
filters.append("[v0][v1][v2]concat=n=3:v=1:a=0[v]")
filters.append(f"[3:a]atrim=0:{TOTAL},asetpts=PTS-STARTPTS[base]")

audio_labels = ["[base]"]
for i, seg in enumerate(SEGS):
    start_ms = int(round(TL["segments"][seg["name"]]["start"] * 1000))
    label = f"[a{i+1}]"
    filters.append(f"[{i+4}:a]adelay={start_ms}|{start_ms}{label}")
    audio_labels.append(label)
filters.append(
    "".join(audio_labels) + f"amix=inputs={len(audio_labels)}:duration=first:normalize=0,"
    f"afade=t=in:st=0:d=0.4,afade=t=out:st={TOTAL-0.6:.2f}:d=0.6[a]"
)

cmd += ["-filter_complex", ";".join(filters)]
cmd += [
    "-map", "[v]", "-map", "[a]",
    "-c:v", "libx264", "-preset", "slow", "-crf", "18",
    "-pix_fmt", "yuv420p", "-profile:v", "high", "-level", "4.2", "-r", "30",
    "-c:a", "aac", "-b:a", "192k", "-ar", "48000",
    "-movflags", "+faststart",
    str(ROOT / "PolicyGuard-PolicyGuard-Demo-1080p.mp4"),
]
print(f"Assembling {TOTAL:.2f}s 1080p film with {len(SEGS)} narration segments…")
subprocess.run(cmd, check=True)
print("Done:", ROOT / "PolicyGuard-PolicyGuard-Demo-1080p.mp4")


def ts(seconds):
    seconds = int(seconds)
    return f"{seconds // 60:02d}:{seconds % 60:02d}"


lines = [
    "PolicyGuard — Demo Video Transcript",
    "Open Agentic Web Challenge · MVP 0.3 (worldwide-agentic-web-mvp-0.3)",
    f"Video: PolicyGuard-PolicyGuard-Demo-1080p.mp4 (1920x1080, 30 fps)",
    "Narrator: male voice (clear English narration)",
    "=" * 72,
    "",
]
for seg in SEGS:
    start = TL["segments"][seg["name"]]["start"]
    lines.append(f"[{ts(start)}] {seg['text']}")
    lines.append("")
lines += [
    "=" * 72,
    "Scene guide:",
    f"  {ts(0)} Intro title card",
    f"  {ts(TL['segments']['discovery']['start'])} Origin A dashboard — peer discovery and spec lint",
    f"  {ts(TL['segments']['scenario1']['start'])} Scenario 1: read discovery across origins",
    f"  {ts(TL['segments']['consent']['start'])} HITL consent card",
    f"  {ts(TL['segments']['commit']['start'])} Consent-approved cross-origin commit",
    f"  {ts(TL['segments']['receipt']['start'])} Signed audit receipt",
    f"  {ts(TL['segments']['supplier']['start'])} Origin B supplier storefront",
    f"  {ts(TL['segments']['freight']['start'])} Origin C freight storefront",
    f"  {ts(TL['segments']['breach']['start'])} Scenario 2: budget guardrail block",
    f"  {ts(TL['segments']['injection']['start'])} Scenario 3: prompt injection defense",
    f"  {ts(TL['segments']['wire']['start'])} Wire trace and slydata isolation",
    f"  {ts(TL['segments']['outro']['start'])} Outro title card",
]
(ROOT / "demo-transcript.txt").write_text("\n".join(lines) + "\n")
print("Transcript:", ROOT / "demo-transcript.txt")
