// Run with: node --test wbird-gui/test-js/
import test from "node:test";
import assert from "node:assert/strict";
import { SOUND_KEY, TONES, toneNotes, readSoundPref, writeSoundPref, createSoundPlayer } from "../ui/js/sound.js";

function fakeAudio() {
  const made = { oscillators: [], gains: [] };
  const ctx = {
    currentTime: 1,
    destination: {},
    createOscillator() {
      const osc = {
        type: "", frequency: { setValueAtTime(v, t) { osc.f = [v, t]; } },
        connect(node) { return node; }, start(t) { osc.startAt = t; }, stop(t) { osc.stopAt = t; },
      };
      made.oscillators.push(osc);
      return osc;
    },
    createGain() {
      const amp = {
        gain: { setValueAtTime() {}, exponentialRampToValueAtTime() {} },
        connect(node) { return node; },
      };
      made.gains.push(amp);
      return amp;
    },
  };
  return { ctx, made };
}

test("every tone is a short list of notes with a start, pitch, length and gain", () => {
  for (const [name, notes] of Object.entries(TONES)) {
    assert.ok(notes.length > 0, `${name} has notes`);
    for (const n of notes) {
      assert.ok(n.at >= 0 && n.freq > 0 && n.dur > 0 && n.gain > 0 && n.gain < 0.2, `${name} note is in range`);
      assert.ok(["sine", "triangle", "square"].includes(n.type), `${name} uses a basic waveform`);
      assert.ok(n.dur < 0.5, `${name} is short`);
    }
  }
});

test("an unknown tone name has no notes, including names that only look like properties", () => {
  assert.deepEqual(toneNotes("nope"), []);
  assert.deepEqual(toneNotes("toString"), []);
  assert.equal(toneNotes("arm"), TONES.arm);
});

test("sounds are off unless the stored choice says on, and a broken store reads as off", () => {
  assert.equal(readSoundPref({ getItem: () => null }), false);
  assert.equal(readSoundPref({ getItem: () => "off" }), false);
  assert.equal(readSoundPref({ getItem: () => "on" }), true);
  assert.equal(readSoundPref({ getItem: () => { throw new Error("denied"); } }), false);
  assert.equal(readSoundPref(undefined), false);
});

test("the choice is written under its key, and a refused write does not throw", () => {
  const store = new Map();
  const storage = { setItem: (k, v) => store.set(k, v), getItem: (k) => store.get(k) ?? null };
  writeSoundPref(true, storage);
  assert.equal(store.get(SOUND_KEY), "on");
  assert.equal(readSoundPref(storage), true);
  writeSoundPref(false, storage);
  assert.equal(store.get(SOUND_KEY), "off");
  assert.doesNotThrow(() => writeSoundPref(true, { setItem() { throw new Error("full"); } }));
});

test("a player that is off plays nothing and never creates an audio context", () => {
  let made = 0;
  const player = createSoundPlayer({ makeContext: () => { made += 1; return fakeAudio().ctx; } });
  assert.equal(player.enabled, false);
  assert.equal(player.play("arm"), false);
  assert.equal(made, 0);
});

test("a player that is on schedules one oscillator per note of the tone", () => {
  const { ctx, made } = fakeAudio();
  const player = createSoundPlayer({ enabled: true, makeContext: () => ctx });
  assert.equal(player.play("success"), true);
  assert.equal(made.oscillators.length, TONES.success.length);
  assert.equal(made.oscillators[0].startAt, 1);
});

test("turning sounds off silences the player again, and an unknown name plays nothing", () => {
  const { ctx, made } = fakeAudio();
  const player = createSoundPlayer({ enabled: true, makeContext: () => ctx });
  player.setEnabled(false);
  assert.equal(player.play("refuse"), false);
  player.setEnabled(true);
  assert.equal(player.play("missing"), false);
  assert.equal(made.oscillators.length, 0);
});

test("an audio device that fails is swallowed, so a run is never broken by a sound", () => {
  const player = createSoundPlayer({ enabled: true, makeContext: () => { throw new Error("no device"); } });
  assert.equal(player.play("arm"), false);
});
