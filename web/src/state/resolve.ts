// Turn user input ("0x7ffd..", "main", "libc:system", "rsp", "rsp+0x10") into an address.
import { api } from '../api';
import { isMissing, parseNum } from '../fmt';
import { getState } from './store';

export async function resolveAddr(text: string): Promise<bigint> {
  const s = text.trim();
  const { runId, t, summary } = getState();
  if (!runId) throw new Error('no run open');
  const m = /^(.+?)\s*([+-])\s*(0x[0-9a-f]+|\d+)$/i.exec(s);
  if (m && !/^0x[0-9a-f]+$/i.test(s)) {
    const base = await resolveAddr(m[1]);
    const off = parseNum(m[3]) ?? 0n;
    return m[2] === '+' ? base + off : base - off;
  }
  // an address written without 0x is hex, as objdump and gdb print them (401196 = 0x401196)
  if (/^[0-9a-f]+$/i.test(s) && /^\d/.test(s)) return BigInt('0x' + s);
  const n = parseNum(s);
  if (n !== null && /^(0x|\d)/i.test(s)) return n;
  if (summary?.regs.includes(s.toLowerCase())) {
    const st = await api.state(runId, t);
    const r = st.regs.find((x) => x.reg === s.toLowerCase());
    if (r) return BigInt(r.value);
  }
  const r = await api.resolve(runId, s, t);
  if (isMissing(r.addr)) throw new Error(`${s}: ${r.addr.reason}`);
  return BigInt(r.addr);
}
