// JSON parse that keeps integers beyond 2^53 exact (as BigInt).
// The server emits 64-bit words as plain JSON numbers; JSON.parse would round them.

const MARK = '@@pwnix-bigint@@';

export function parseJson(text: string): unknown {
  if (!/\d{16,}/.test(text)) return JSON.parse(text);
  let out = '';
  let last = 0;
  let inStr = false;
  const n = text.length;
  for (let i = 0; i < n; i++) {
    const c = text.charCodeAt(i);
    if (inStr) {
      if (c === 92 /* \ */) i++;
      else if (c === 34 /* " */) inStr = false;
      continue;
    }
    if (c === 34) { inStr = true; continue; }
    if (c === 45 /* - */ || (c >= 48 && c <= 57)) {
      let j = i + 1;
      while (j < n) {
        const d = text.charCodeAt(j);
        if ((d >= 48 && d <= 57) || d === 46 || d === 101 || d === 69 || d === 43 || d === 45) j++;
        else break;
      }
      const tok = text.slice(i, j);
      if (/^-?\d{16,}$/.test(tok)) {
        const v = BigInt(tok);
        const abs = v < 0n ? -v : v;
        if (abs > BigInt(Number.MAX_SAFE_INTEGER)) {
          out += text.slice(last, i) + '"' + MARK + tok + '"';
          last = j;
        }
      }
      i = j - 1;
    }
  }
  out += text.slice(last);
  return JSON.parse(out, (_k, v) =>
    typeof v === 'string' && v.startsWith(MARK) ? BigInt(v.slice(MARK.length)) : v);
}
