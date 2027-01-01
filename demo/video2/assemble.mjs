#!/usr/bin/env node
/**
 * Assemble the overview video (1920x1080, 30 fps, 1:48):
 *
 *   1. intro motion graphics  (frames/intro.mp4, rendered from intro.html)
 *   2. screen recording       (raw-screen.mp4) with
 *        - a slow zoom on each of the two "Review actions" confirmation dialogs
 *        - a slim chapter progress bar with ticks along the top edge
 *        - chapter pills that fade in at the start of each act
 *   3. outro motion graphics  (frames/outro.mp4, rendered from outro.html)
 *
 * Audio: en-US-AndrewNeural narration (audio/<id>.wav) placed per chapter, over a
 * quiet ambient pad (audio/pad.wav).
 *
 *   node demo/video2/assemble.mjs            # final encode
 *   node demo/video2/assemble.mjs --preview  # fast encode to preview.mp4
 */
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '../..');
const FFMPEG = path.join(ROOT, '.video-tools/ffmpeg');
const PREVIEW = process.argv.includes('--preview');
const OUT = path.join(HERE, PREVIEW ? 'preview.mp4' : 'PolicyGuard-Overview-1080p.mp4');

const FPS = 30;
const spec = JSON.parse(readFileSync(path.join(HERE, 'chapters.json'), 'utf8'));
const INTRO = spec.intro;
const OUTRO = spec.outro;
const SCREEN = spec.screen ?? 85.8;
const TOTAL = INTRO + SCREEN + OUTRO;
const SCREEN_FRAMES = Math.round(SCREEN * FPS);

const narration = JSON.parse(readFileSync(path.join(HERE, 'audio/durations.json'), 'utf8'));
const dur = Object.fromEntries(narration.map((s) => [s.id, s.duration]));
const ORDER = ['intro', ...spec.chapters.map((c) => c.id), 'outro'];

/* ---------------- narration placement ---------------- */
const lead = spec.narration.lead;
const audioStart = { intro: spec.narration.intro.start, outro: INTRO + SCREEN + spec.narration.outro.lead };
for (const ch of spec.chapters) audioStart[ch.id] = INTRO + ch.start + lead;

console.log('narration placement:');
for (let i = 0; i < ORDER.length; i += 1) {
  const id = ORDER[i];
  const start = audioStart[id];
  const end = start + dur[id];
  const next = i + 1 < ORDER.length ? audioStart[ORDER[i + 1]] : TOTAL;
  if (end > next - 0.12) throw new Error(`narration "${id}" ends at ${end.toFixed(2)}s, too close to the next clip at ${next.toFixed(2)}s`);
  if (end > TOTAL - 0.1) throw new Error(`narration "${id}" runs past the end of the video`);
  console.log(`  ${id.padEnd(9)} ${start.toFixed(2)}s → ${end.toFixed(2)}s  (${dur[id].toFixed(2)}s)`);
}
console.log(`video length: ${TOTAL.toFixed(2)}s  (intro ${INTRO}s + screen ${SCREEN}s + outro ${OUTRO}s)`);
if (TOTAL >= 120) throw new Error('video is 2 minutes or longer');

/* ---------------- zoom on the confirmation dialogs ---------------- */
const f = (t) => Math.round(t * FPS);
let zExpr = '1';
for (let i = spec.zooms.length - 1; i >= 0; i -= 1) {
  const z = spec.zooms[i];
  const a = f(z.in); const b = f(z.full); const c = f(z.hold); const d = f(z.out);
  const k = (z.scale - 1).toFixed(4);
  zExpr = `if(lt(on,${a}),1,if(lt(on,${b}),1+${k}*(on-${a})/${b - a},if(lt(on,${c}),${z.scale},if(lt(on,${d}),${z.scale}-${k}*(on-${c})/${d - c},${zExpr}))))`;
}

/* ---------------- filter graph ---------------- */
const args = ['-y', '-loglevel', 'warning', '-stats'];
const addInput = (...a) => args.push(...a);

// 0 intro, 1 raw screen, 2 outro, 3 progress bar, 4..9 captions, 10.. narration, 18 pad
addInput('-i', path.join(HERE, 'frames/intro.mp4'));
addInput('-i', path.join(HERE, 'raw-screen.mp4'));
addInput('-i', path.join(HERE, 'frames/outro.mp4'));
addInput('-loop', '1', '-framerate', String(FPS), '-t', String(SCREEN), '-i', path.join(HERE, 'frames/bar.png'));
for (let i = 0; i < spec.chapters.length; i += 1) {
  addInput('-loop', '1', '-framerate', String(FPS), '-t', String(SCREEN), '-i', path.join(HERE, `frames/captions/cap_${String(i).padStart(4, '0')}.png`));
}
for (const id of ORDER) addInput('-i', path.join(HERE, 'audio', `${id}.wav`));
const PAD_INDEX = 4 + spec.chapters.length + ORDER.length;
addInput('-i', path.join(HERE, 'audio/pad.wav'));

const filters = [];
filters.push(`[0:v]fps=${FPS},format=yuv420p,setsar=1,settb=AVTB,setpts=PTS-STARTPTS[v0]`);
filters.push(`[2:v]fps=${FPS},format=yuv420p,setsar=1,settb=AVTB,setpts=PTS-STARTPTS[v2]`);

// body: zoompan over the 2x upscaled recording, then trim to an exact frame count
filters.push(
  `[1:v]fps=${FPS},scale=3840:2160:flags=lanczos,` +
  `zoompan=z='${zExpr}':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d=1:s=1920x1080:fps=${FPS},` +
  `trim=end_frame=${SCREEN_FRAMES},setpts=PTS-STARTPTS,setsar=1,format=yuv420p[zb]`,
);
// progress bar slides in from the left across the body
filters.push(`[zb][3:v]overlay=x='-W+W*t/${SCREEN}':y=0:shortest=1[vb0]`);

// chapter pills: fade alpha in/out, overlay during their window
let prev = 'vb0';
spec.chapters.forEach((ch, i) => {
  const start = ch.start + 0.15;
  const end = ch.start + ch.pill;
  const fadeOut = Math.max(start + 0.4, end - 0.45);
  filters.push(`[${4 + i}:v]format=rgba,fade=t=in:st=${start.toFixed(2)}:d=0.35:alpha=1,fade=t=out:st=${fadeOut.toFixed(2)}:d=0.45:alpha=1[c${i}]`);
  const out = `vb${i + 1}`;
  filters.push(`[${prev}][c${i}]overlay=0:0:enable='between(t,${start.toFixed(2)},${end.toFixed(2)})'[${out}]`);
  prev = out;
});
filters.push(`[${prev}]format=yuv420p,setsar=1,settb=AVTB,setpts=PTS-STARTPTS,fade=t=in:st=0:d=0.5,fade=t=out:st=${(SCREEN - 0.5).toFixed(2)}:d=0.5[vb]`);

// concat intro + body + outro
filters.push(`[v0][vb][v2]concat=n=3:v=1:a=0[v]`);

// audio: delay each narration clip, normalise the voice, then add the pad underneath
const voiceLabels = [];
ORDER.forEach((id, i) => {
  const ms = Math.round(audioStart[id] * 1000);
  filters.push(`[${4 + spec.chapters.length + i}:a]aresample=48000,adelay=${ms}|${ms}[n${i}]`);
  voiceLabels.push(`[n${i}]`);
});
filters.push(`${voiceLabels.join('')}amix=inputs=${ORDER.length}:duration=longest:normalize=0,loudnorm=I=-16:TP=-1.5:LRA=11,aresample=48000[voice]`);
filters.push(`[${PAD_INDEX}:a]aresample=48000,afade=t=in:st=0:d=1.2,afade=t=out:st=${(TOTAL - 2.4).toFixed(2)}:d=2.4[pad]`);
filters.push(`[voice][pad]amix=inputs=2:duration=first:normalize=0[a]`);

args.push('-filter_complex', filters.join(';'));
args.push('-map', '[v]', '-map', '[a]');
args.push('-t', String(TOTAL));
if (PREVIEW) {
  args.push('-c:v', 'libx264', '-preset', 'veryfast', '-crf', '22');
} else {
  args.push('-c:v', 'libx264', '-preset', 'slow', '-crf', '15');
}
args.push('-pix_fmt', 'yuv420p', '-r', String(FPS),
  '-colorspace', 'bt709', '-color_primaries', 'bt709', '-color_trc', 'bt709', '-color_range', 'tv',
  '-c:a', 'aac', '-b:a', '192k', '-ar', '48000', '-ac', '2',
  '-movflags', '+faststart', OUT);

const started = Date.now();
const run = spawnSync(FFMPEG, args, { stdio: 'inherit' });
if (run.status !== 0) process.exit(run.status ?? 1);
console.log(`\nwrote ${OUT} in ${((Date.now() - started) / 1000).toFixed(0)}s`);
