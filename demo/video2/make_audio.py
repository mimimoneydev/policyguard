"""Generate the narration for demo/video2 with edge-tts (en-US-AndrewNeural) and
measure each scene. Writes audio/<id>.mp3, audio/<id>.wav (48 kHz stereo) and
audio/durations.json.
"""
import json
import subprocess
import sys
import time
import wave
from pathlib import Path

HERE = Path(__file__).resolve().parent
AUDIO = HERE / "audio"
if not AUDIO.exists():
    AUDIO.mkdir(parents=True)
FFMPEG = HERE.parent.parent / ".video-tools" / "ffmpeg"
EDGE_TTS = "edge-tts"


def wav_seconds(path):
    with wave.open(str(path), "rb") as w:
        return round(w.getnframes() / w.getframerate(), 3)


def synth(text, voice, rate, mp3_path, attempts=10):
    for attempt in range(1, attempts + 1):
        if mp3_path.exists():
            mp3_path.unlink()
        result = subprocess.run([EDGE_TTS, "--voice", voice, f"--rate={rate}",
                                 "--text", text, "--write-media", str(mp3_path)],
                                capture_output=True, text=True)
        if result.returncode == 0 and mp3_path.exists() and mp3_path.stat().st_size > 2000:
            return
        tail = (result.stderr or result.stdout or "").strip().splitlines()
        print(f"  retry {attempt}/{attempts} for {mp3_path.name}: {tail[-1] if tail else 'no output'}")
        time.sleep(4 * attempt)
    raise RuntimeError(f"edge-tts failed for {mp3_path.name}")


def main():
    spec = json.loads((HERE / "narration.json").read_text())
    voice, rate = spec["voice"], spec["rate"]
    force = "--force" in sys.argv
    out = []
    for scene in spec["scenes"]:
        mp3 = AUDIO / f"{scene['id']}.mp3"
        wav = AUDIO / f"{scene['id']}.wav"
        if force or not (mp3.exists() and mp3.stat().st_size > 2000):
            synth(scene["text"], voice, rate, mp3)
        subprocess.run([str(FFMPEG), "-y", "-loglevel", "error", "-i", str(mp3),
                        "-ar", "48000", "-ac", "2", str(wav)], check=True)
        seconds = wav_seconds(wav)
        out.append({"id": scene["id"], "text": scene["text"], "file": str(wav), "duration": seconds})
        print(f"{scene['id']:8s} {seconds:6.2f}s  {scene['text'][:60]}…")
    (AUDIO / "durations.json").write_text(json.dumps(out, indent=2))
    print(f"\nTOTAL NARRATION: {sum(s['duration'] for s in out):.1f}s")


if __name__ == "__main__":
    main()
