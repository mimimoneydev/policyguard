"""Synthesise a quiet ambient pad bed for demo/video2 (audio/pad.wav).

Pure additive synthesis with numpy: slow chord pads (detuned sines + a touch of
second harmonic), long crossfades, per-voice tremolo and a very soft low-passed
noise floor. It sits about 17 dB under the narration, just enough to take the
silence out of the room.
"""
import wave
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
SR = 48000
DURATION = 108.8
TARGET_RMS_DB = -33.0

CHORDS = [
    [110.00, 164.81, 246.94, 261.63, 329.63],   # Am9
    [87.31, 130.81, 164.81, 220.00, 261.63],    # Fmaj7
    [130.81, 196.00, 246.94, 329.63, 392.00],   # Cmaj7
    [98.00, 146.83, 246.94, 329.63, 293.66],    # G6
    [110.00, 164.81, 246.94, 261.63, 392.00],   # Am9 (open)
    [146.83, 220.00, 261.63, 329.63, 349.23],   # Dm9
    [87.31, 130.81, 220.00, 329.63, 261.63],    # Fmaj7
    [98.00, 146.83, 246.94, 329.63, 196.00],    # G6
]


def main():
    n = int(SR * DURATION)
    t_all = np.arange(n) / SR
    rng = np.random.default_rng(7)
    left = np.zeros(n)
    right = np.zeros(n)

    seg_len = 17.4
    xfade = 4.0
    step = seg_len - xfade
    seg_n = int(SR * seg_len)

    for ci, chord in enumerate(CHORDS):
        start = int(ci * step * SR)
        end = min(n, start + seg_n)
        m = end - start
        if m <= 0:
            break
        tt = np.arange(m) / SR
        # raised-cosine envelope with long fades at both ends
        fade = int(SR * xfade)
        env = np.ones(m)
        ramp = 0.5 - 0.5 * np.cos(np.linspace(0, np.pi, min(fade, m)))
        env[:len(ramp)] *= ramp
        env[-len(ramp):] *= ramp[::-1]
        for ni, f in enumerate(chord):
            amp = 0.22 / (1 + 0.35 * ni)
            ph = rng.uniform(0, 2 * np.pi)
            trem = 1 + 0.16 * np.sin(2 * np.pi * (0.055 + 0.012 * ni) * tt + ph)
            det = 0.0016
            fl = f * (1 - det)
            fr = f * (1 + det)
            l = np.sin(2 * np.pi * fl * tt + ph) + 0.16 * np.sin(2 * np.pi * 2 * fl * tt + ph * 1.7)
            r = np.sin(2 * np.pi * fr * tt + ph + 0.6) + 0.16 * np.sin(2 * np.pi * 2 * fr * tt + ph * 1.3)
            left[start:end] += amp * env * trem * l
            right[start:end] += amp * env * trem * r

    # very soft, low-passed noise floor for warmth (decorrelated L/R)
    def air():
        x = rng.standard_normal(n)
        spec = np.fft.rfft(x)
        freqs = np.fft.rfftfreq(n, 1 / SR)
        spec /= 1 + (freqs / 280.0) ** 2
        y = np.fft.irfft(spec, n)
        return y / (np.max(np.abs(y)) + 1e-9)

    left += 0.35 * air()
    right += 0.35 * air()

    # gentle fade in / out over the whole piece
    fade_in = int(SR * 2.0)
    fade_out = int(SR * 3.0)
    g = np.ones(n)
    g[:fade_in] = np.linspace(0, 1, fade_in) ** 2
    g[-fade_out:] = np.linspace(1, 0, fade_out) ** 2
    left *= g
    right *= g

    rms = np.sqrt((np.mean(left ** 2) + np.mean(right ** 2)) / 2)
    target = 10 ** (TARGET_RMS_DB / 20)
    gain = target / (rms + 1e-12)
    left *= gain
    right *= gain
    peak = max(np.max(np.abs(left)), np.max(np.abs(right)))
    print(f"pad: rms target {TARGET_RMS_DB} dBFS, peak {20 * np.log10(peak):.1f} dBFS, {DURATION:.1f}s")

    stereo = np.empty(2 * n, dtype=np.int16)
    stereo[0::2] = np.clip(left * 32767, -32767, 32767).astype(np.int16)
    stereo[1::2] = np.clip(right * 32767, -32767, 32767).astype(np.int16)
    with wave.open(str(HERE / "audio" / "pad.wav"), "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(SR)
        w.writeframes(stereo.tobytes())
    print("wrote audio/pad.wav")


if __name__ == "__main__":
    main()
