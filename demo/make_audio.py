"""Generate the male narration segments and measure their durations."""
import json
import subprocess
import wave
from pathlib import Path

ROOT = Path(__file__).resolve().parent
AUDIO = ROOT / "audio"
AUDIO.mkdir(exist_ok=True)
FFMPEG = ROOT.parent / ".video-tools" / "ffmpeg"
VOICE = "Reed (English (US))"

SEGMENTS = [
    ("intro", "PolicyGuard and PolicyGuard. A zero backend, multi origin procurement mesh built for the Open Agentic Web Challenge."),
    ("discovery", "Three independent static origins. Each publishes a well known discovery file, an agent manifest, and a network definition. No server, no proxy."),
    ("lint", "The buyer orchestrator validates every manifest, checks the schemas, and pins SHA two hundred fifty six fingerprints before it will trust a peer."),
    ("scenario1", "Scenario one. Five hundred solar cold chain sensors to Kampala. PolicyGuard verifies both peers, then reads inventory, a binding quote, freight, duty, and export compliance across origins."),
    ("consent", "Before anything mutates state, execution halts. The consent card shows the verified hashes, the exact JSON payloads, and the full commitment: eleven thousand two hundred ten dollars."),
    ("commit", "The buyer approves and signs. Only then are consent tokens minted, and the supplier and freight bridges commit the allocation and the waybill."),
    ("receipt", "A signed audit receipt captures every hash, payload, policy verdict and security event. Downloadable, reproducible, auditable."),
    ("supplier", "On origin B, the reservation appears in the supplier's own persistent state, on a genuinely independent node."),
    ("freight", "On origin C, the waybill is booked against an East Africa corridor, with duty and transit already quoted."),
    ("breach", "Scenario two. Twelve hundred units. Landed cost jumps to twenty six thousand two hundred thirty two dollars, above the twelve thousand ceiling. PolicyGuard blocks before any consent card or write action."),
    ("injection", "Scenario three. The supplier injects a hidden bidi override instruction. PolicyGuard strips the Unicode controls and instruction phrases, logs a blocked injection event, and the planner sees only clean data."),
    ("wire", "The wire trace proves raw credentials never leave the browser. slydata stays in memory, and leak detection reads none."),
    ("outro", "Three origins. Verified manifests. Deterministic guardrails. Human consent. PolicyGuard and PolicyGuard, built for the Open Agentic Web Challenge."),
]


def duration(path):
    with wave.open(str(path), "rb") as w:
        return round(w.getnframes() / w.getframerate(), 3)


result = []
for index, (name, text) in enumerate(SEGMENTS, 1):
    aiff = AUDIO / f"{index:02d}-{name}.aiff"
    wav = AUDIO / f"{index:02d}-{name}.wav"
    subprocess.run(["say", "-v", VOICE, "-r", "172", "-o", str(aiff), text], check=True)
    subprocess.run([str(FFMPEG), "-y", "-loglevel", "error", "-i", str(aiff),
                    "-ar", "48000", "-ac", "2", str(wav)], check=True)
    secs = duration(wav)
    result.append({"name": name, "text": text, "file": str(wav), "duration": secs})
    print(f"{index:02d} {name:12s} {secs:6.2f}s  {text[:58]}...")

(AUDIO / "durations.json").write_text(json.dumps(result, indent=2))
print(f"\nTOTAL NARRATION: {sum(s['duration'] for s in result):.1f}s")
