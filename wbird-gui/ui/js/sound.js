// Tactile sound effects, synthesized with Web Audio: no audio files are shipped or fetched, so the page's
// CSP needs no media source. Off by default; the choice is kept in localStorage and only ever read or
// written inside try/catch, because some webviews refuse storage.

export const SOUND_KEY = "wbird.sounds";

// Each tone is a short list of notes. `at` is the start in seconds, `freq` in hertz, `dur` in seconds.
export const TONES = {
  arm: [
    { at: 0, freq: 660, dur: 0.05, type: "sine", gain: 0.05 },
    { at: 0.05, freq: 990, dur: 0.07, type: "sine", gain: 0.05 },
  ],
  success: [
    { at: 0, freq: 523.25, dur: 0.09, type: "triangle", gain: 0.06 },
    { at: 0.08, freq: 784, dur: 0.14, type: "triangle", gain: 0.06 },
  ],
  refuse: [
    { at: 0, freq: 196, dur: 0.16, type: "square", gain: 0.025 },
  ],
};

/** The notes for a named tone, or none for a name that is not one. */
export function toneNotes(name) {
  return Object.prototype.hasOwnProperty.call(TONES, name) ? TONES[name] : [];
}

/** Reads the stored choice. Sounds are off unless the user has turned them on. */
export function readSoundPref(storage = globalThis.localStorage) {
  try {
    return storage?.getItem(SOUND_KEY) === "on";
  } catch (_) {
    return false;
  }
}

export function writeSoundPref(on, storage = globalThis.localStorage) {
  try {
    storage?.setItem(SOUND_KEY, on ? "on" : "off");
  } catch (_) {
    // Without storage the choice lasts for this session only, which is still the user's choice.
  }
}

/**
 * A player that schedules the notes of a tone on an audio context. `makeContext` is called lazily on the
 * first sound, so nothing touches audio until the user has turned sounds on. Nothing plays while off.
 */
export function createSoundPlayer({ enabled = false, makeContext = () => new (globalThis.AudioContext || globalThis.webkitAudioContext)() } = {}) {
  let on = enabled;
  let ctx = null;

  function context() {
    if (!ctx) ctx = makeContext();
    return ctx;
  }

  return {
    get enabled() {
      return on;
    },
    setEnabled(value) {
      on = Boolean(value);
    },
    play(name) {
      if (!on) return false;
      const notes = toneNotes(name);
      if (notes.length === 0) return false;
      try {
        const audio = context();
        const start = audio.currentTime;
        for (const note of notes) {
          const osc = audio.createOscillator();
          const amp = audio.createGain();
          osc.type = note.type;
          osc.frequency.setValueAtTime(note.freq, start + note.at);
          amp.gain.setValueAtTime(0.0001, start + note.at);
          amp.gain.exponentialRampToValueAtTime(note.gain, start + note.at + 0.01);
          amp.gain.exponentialRampToValueAtTime(0.0001, start + note.at + note.dur);
          osc.connect(amp).connect(audio.destination);
          osc.start(start + note.at);
          osc.stop(start + note.at + note.dur + 0.02);
        }
        return true;
      } catch (_) {
        // A sound is decoration; a missing audio device must never break a run.
        return false;
      }
    },
  };
}
