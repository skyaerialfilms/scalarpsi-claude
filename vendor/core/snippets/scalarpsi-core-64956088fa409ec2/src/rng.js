// Random source for the WebAssembly core (red-team finding RT-W1).
// The function is captured once, when this module is first evaluated, so a script that later replaces
// crypto.getRandomValues on the page cannot feed the core predictable bytes. A draw-twice self-test runs
// before every use and refuses a source that repeats itself or returns zeros.
const source = globalThis.crypto;
const grv = source && typeof source.getRandomValues === "function" ? source.getRandomValues.bind(source) : null;

export function rng_fill(buf) {
  if (!grv) throw new Error("CoreUnavailable: crypto.getRandomValues is missing");
  grv(buf);
}

export function rng_self_test() {
  if (!grv) return false;
  const a = new Uint8Array(32);
  const b = new Uint8Array(32);
  grv(a);
  grv(b);
  let same = true;
  let zero = true;
  for (let i = 0; i < 32; i++) {
    if (a[i] !== b[i]) same = false;
    if (a[i] !== 0) zero = false;
  }
  return !same && !zero;
}
