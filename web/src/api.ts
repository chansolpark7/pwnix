// Typed client for the analyzer server (pwnix/analyzer/server/app.py).
import { parseJson } from './json';
import type { Int, Missing } from './fmt';

// ---------------------------------------------------------------- auth --
let token = '';

/** Read ?token= once, keep it in memory, strip it from the address bar. */
export function initToken(): void {
  const q = new URLSearchParams(location.search);
  const t = q.get('token');
  if (t) {
    token = t;
    sessionStorage.setItem('pwnix.token', t);
    q.delete('token');
    const rest = q.toString();
    history.replaceState(null, '', location.pathname + (rest ? '?' + rest : '') + location.hash);
  } else {
    token = sessionStorage.getItem('pwnix.token') || '';
  }
}

export function hasToken(): boolean { return !!token; }

// ------------------------------------------------------------- request --
export interface Timing { server: number | null; total: number; path: string }
type TimingListener = (t: Timing) => void;
const timingListeners = new Set<TimingListener>();
export function onTiming(f: TimingListener): () => void {
  timingListeners.add(f);
  return () => { timingListeners.delete(f); };
}

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

type Params = Record<string, string | number | bigint | boolean | null | undefined>;

function qs(params?: Params): string {
  if (!params) return '';
  const parts: string[] = [];
  for (const [k, v] of Object.entries(params)) {
    if (v === null || v === undefined || v === '') continue;
    parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(String(v)));
  }
  return parts.length ? '?' + parts.join('&') : '';
}

async function request<T>(method: string, path: string, params?: Params, body?: unknown,
                          signal?: AbortSignal, raw = false): Promise<T> {
  const t0 = performance.now();
  const headers: Record<string, string> = { 'X-Pwnix-Token': token };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const r = await fetch('/api' + path + qs(params), {
    method, headers, signal, body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await r.text();
  const el = r.headers.get('X-Elapsed-Ms');
  const timing = { server: el ? parseFloat(el) : null, total: performance.now() - t0, path };
  timingListeners.forEach((f) => f(timing));
  if (!r.ok) {
    let msg = text;
    try {
      const j = JSON.parse(text);
      if (j && j.detail) {
        msg = Array.isArray(j.detail)
          ? j.detail.map((d: { loc?: unknown[]; msg?: string }) => `${(d.loc || []).slice(1).join('.')}: ${d.msg}`).join('; ')
          : String(j.detail);
      }
    } catch { /* plain */ }
    throw new ApiError(r.status, `${r.status} ${msg || r.statusText}`);
  }
  return (raw ? text : parseJson(text)) as T;
}

/** Where code named like the query ran (G): function calls, library calls, syscalls. */
export interface SymGroup { name: string; kind: 'func' | 'call' | 'syscall'; count: number; hits: { t: number; from: string | null }[] }

const get = <T>(path: string, params?: Params, signal?: AbortSignal) => request<T>('GET', path, params, undefined, signal);

// --------------------------------------------------------------- types --
export type Maybe<T> = T | Missing;

export interface Project { sha256: string; binary: string; runs: number; last: number }
export interface Notes { name: string; memo: string; tags: string[]; bookmarks: unknown[] }
export interface RunInfo {
  id: string; path: string; project: string | null; binary: string; started: number | null;
  argv: string[]; reason: string | null; code: number | null; sig: string | null; ticks: number | null;
  sent: number; received: number; sent_preview: string; exec_path: string | null; stopped: boolean;
  arch: string | null; notes: Notes;
}
export interface Job { id: string; label: string; state: 'running' | 'done' | 'error'; progress: number | null; error: string | null }
export interface FileRef { path: string; sha256: string | null; build_id: string | null; size: number; first_tick: number; local: string | null; status: string; reason: string | null }
export interface Checksec {
  files: { path: string; base: Int; kind: string }[];
  main: Maybe<{ nx: boolean; pie: boolean; canary: boolean; relro: string; fortify: boolean; static: boolean }>;
  aslr: { requested: string; effective: boolean };
}
export interface Summary {
  id: string; n: number; arch: string; w: number; end: Record<string, unknown> | null;
  summary: Record<string, unknown>; main: string; regs: string[]; ip: string; sp: string; bp: string;
  info: RunInfo; files: FileRef[]; checksec: Checksec; entry: Int | null;
}
export interface Operand {
  text: string; span: [number, number]; read: boolean; write: boolean; size: number;
  kind: 'reg' | 'mem' | 'imm' | string; reg?: string; imm?: Int; mem?: unknown[];
}
export interface TickRow {
  i: number; kind: 'step' | 'call' | 'syscall' | string; pc: Int; mode: string; text: string;
  sym: string | null; depth?: number; mnemonic?: string; op_str?: string; operands?: Operand[]; name?: string;
  target_sym?: string; child?: ScopeChild;
  branch?: { cond: boolean; taken: boolean; to: Int; back: boolean; sym?: string | null };
}

export interface ListingInsn {
  addr: Int; size: number; known: boolean; text?: string; mnemonic?: string; op_str?: string;
  kind?: 'call' | 'jcc' | 'jmp' | 'ret' | null; target?: Int; target_sym?: string;
  count?: number; here?: number; taken?: number; fall?: number; line?: number; file?: string; src?: string;
  line_bp?: boolean;   // a breakpoint on this instruction's source line stops here
}
export interface Listing {
  name: string; lo: Int; hi: Int; truncated: boolean; pc: Int | null; next_pc: Int | null; uid: number;
  insns: ListingInsn[]; binary: string | null;
}

/** A call made on a line of a function scope: the callee's ticks are behind it. */
export interface ScopeChild {
  uid: number; name: string; entered: number; exit: number | null; ticks: number; via: string;
  lib?: { i: number; kind: string; text: string };
}

export interface SourcePos {
  pc: Int | null; file: string | null; name?: string; line: number | null; func: string | null;
  binary?: string; reason: string | null;
}
export interface SourceFileRef { file: string; name: string; binary: string; local: string | null; lines: number }
export interface SourceFile {
  file: string; name: string; binary: string; local: string | null; reason: string | null;
  lines: string[] | null; code: number[]; hits: Record<string, number>;
}

export interface StringsResp {
  strings: { addr: Int; file: string; section: string; len: number; text: string }[];
  truncated: boolean; missing: string[];
}

export interface LocalVar {
  name: string; func: string | null; frame: number; addr: Int; size: number; type: string | null; kind: string;
}

export interface Crumb { uid: number; name: string; entered: number; call_t: number | null; via?: string }

/** The function call running at t: only its own ticks (rows), callers as a breadcrumb. */
export interface ScopeInfo {
  uid: number; name: string; lo: number; hi: number; count: number; index: number | null;
  crumbs: Crumb[]; parent_t: number | null; return_t: number | null;
  child: { uid: number; entered: number; name: string } | null;
}
export interface RegVal { reg: string; value: Int; changed: boolean; kind: string | null; sym: string | null; string: string | null }
export interface MapEntry { lo: Int; hi: Int; perm: string; offset: Int; path: string; kind: string }
export interface StateResp { t: number; regs: RegVal[]; maps: MapEntry[] }
export interface MemResp { addr: Int; hex: string; known: string | null; changed: [Int, number][]; kinds: [Int, string][] }
export interface Writer { addr: Int; tick: number | null; source: string; old: string | null; new: string | null; name: string | null }
export interface Hit { i: number; kind: string; pc: Int; text: string; nth: number; detail: unknown }
export interface Slot {
  lo: Int; size: number; kind: string; name: string | null; type: string | null; cfa_off: number;
  value: string | Missing | null; value_kind: string | null; sym: string | null; writer: number | null; detail: unknown;
  access?: string; count?: number; first?: number;
}
export interface Frame {
  index: number; func: Int; name: string | null; entered: number; via: string; cfa: Int; lo: Int; hi: Int;
  ret_slot: Int; ret_expected: Int; ret_now: Int | null; ret_overwritten: boolean; slots: Slot[];
  source: string; note: string | null;
}
export interface IoOp { i: number; name: string; fd: number; inner: boolean; addr: Int; req: number; ret: number; off: number; size: number }
export interface IoStream { fd: number; dir: 'in' | 'out' | string; total: number; done: number; ops: IoOp[]; data: string }
export interface FileBuf {
  addr: Int; flags: Int; mode: string; buf_base: Int; buf_end: Int; allocated: boolean; pending: string; pending_len: number;
  [k: string]: unknown;
}
export interface IoState {
  t: number; streams: IoStream[]; stdin_kind?: string; fd_changes?: unknown[];
  files?: Record<string, FileBuf | Missing>; stdin_program_consumed?: number | null;
  stdin_buffer_matches_stream?: boolean | null;
  exploit?: { sent: number; received: number; sent_hex: string; received_hex: string; matched: unknown };
}
export interface FlowLoc { kind: string; reg?: string; canon?: string; off?: number; size?: number; addr?: Int; fd?: number }
export interface FlowNode {
  t: number | null; loc: FlowLoc | FlowLoc[] | null; value?: string | Missing | null; pc?: Int; text?: string; edge?: string;
  root?: FlowLoc; children?: FlowNode[]; stopped?: string; sources?: unknown[]; nodes?: number;
}
export interface FlowEvent { t: number; pc: Int; text: string; kind: string; to: FlowLoc[]; detail?: string[] }
export interface FlowFwd { t: number; loc: FlowLoc | FlowLoc[]; events: FlowEvent[]; stopped: string | null; scanned_to: number; alive: FlowLoc[] }
export interface OperandFlow {
  i: number; operand: Operand; text: string; loc: FlowLoc; addr_regs?: string[];
  value_before?: Int | string | Missing; value_after?: Int | string | Missing; reads?: boolean; writes?: boolean;
  origin?: FlowNode | Missing; roots?: FlowNode[]; chain?: number[]; uses?: FlowFwd | Missing | null;
}
export interface Chunk {
  addr: Int; size: number; flags: number; user: Int; prev_inuse: boolean; mmapped: boolean; non_main: boolean;
  next_prev_inuse?: boolean; top?: boolean; in: string[];
}
export interface Bin { index: number; size?: number; kind?: string; count?: number; entries: Int[]; stopped: string | null; head?: Int }
export interface HeapState {
  t: number; version: number[] | Missing; heap: [Int, Int]; chunks: Chunk[]; walk_stopped: string | null;
  tcache: { addr: Int; bins: Bin[]; safe_linking: boolean } | Missing | null;
  arena: { addr: Int; fastbins: Bin[]; bins: Bin[]; top: Int | null; last_remainder: Int | null } | Missing | null;
}
export interface HeapHistory { calls: { i: number; name: string; size?: number; ptr: Int | null }[]; by_pointer: Record<string, number[]> }
export interface StructFieldDef {
  name: string; type: string; ptr: number; dims: number[]; offset: number; size: number; align: number;
  kind?: string; ctype?: string; bits?: number; bit?: number; ref?: string | null; sub?: StructDef | null;
}
export interface StructDef {
  // kind: what the entry is; origin: built-in glibc struct, the program's debug info, or the user's
  name: string; key?: string;   // key: how the user's declaration is stored ('node', 'typedef node', 'enum mode')
  kind?: 'struct' | 'union' | 'typedef' | 'enum'; origin?: 'builtin' | 'dwarf' | 'user';
  builtin: boolean; size: number | null; source: string; union?: boolean; align?: number;
  typedef?: boolean;            // a struct named by a typedef: written without `struct`
  system?: boolean;             // debug info from a system header
  decl?: string | null;         // debug info: the file it is declared in
  target?: string;              // a typedef: the type it names
  fields: StructFieldDef[]; error?: string;   // error: a user declaration that does not lay out
}
/** How C names a definition's type: `struct x`, `union u`, `node_t`, `enum mode`. */
export function structTypeName(d: StructDef): string {
  if (d.kind === 'typedef' || d.kind === 'enum' || d.typedef) return d.name;
  return `${d.union ? 'union' : 'struct'} ${d.name}`;
}
export interface StructField {
  name: string; offset: number; size: number; addr: Int; type: string; known: boolean;
  value?: Int; hex?: string; string?: string; fields?: StructField[]; [k: string]: unknown;
}
export interface StructView { name: string; addr: Int; size: number; t: number; fields: StructField[]; plain?: boolean }
export interface CmpSide { a_len: number; b_len: number; first_diff: number | null; a_at: string | null; b_at: string | null }
export interface RunCompare {
  a: string; b: string; input: CmpSide; output: CmpSide; end: Record<string, Record<string, unknown>>;
  aslr_differs: boolean; note: string | null;
  divergence: { control: { tick: number; reason: string; a: string; b: string } | null; data: { tick: number; reason: string; a: string; b: string } | null };
}
export interface PointCompare {
  a: string; ta: number; b: string; tb: number;
  regs: { reg: string; a: Int; b: Int }[];
  mem: { region: string; a_addr: Int; b_addr: Int; size: number; a: string; b: string }[];
}
export interface NotableEvent { i: number; type: string; group: string; [k: string]: unknown }
export interface FsbView {
  i: number; name: string; fmt_addr: Int; fmt: string; fmt_loc: unknown;
  conversions: { text: string; conv: string; length: string; arg: number; loc: unknown; value: Int | Missing | null; [k: string]: unknown }[];
  ret: Int; [k: string]: unknown;
}

// ------------------------------------------------------------ endpoints --
const R = (id: string) => '/runs/' + encodeURIComponent(id);

export const api = {
  projects: (s?: AbortSignal) => get<Project[]>('/projects', undefined, s),
  runs: (p: { project?: string; tag?: string; reason?: string }, s?: AbortSignal) => get<RunInfo[]>('/runs', p, s),
  open: (id: string) => request<{ ready: boolean; job?: string }>('POST', R(id) + '/open'),
  job: (jid: string) => get<Job>('/jobs/' + jid),
  notes: (id: string) => get<Notes>(R(id) + '/notes'),
  setNotes: (id: string, n: Partial<Notes>) => request<Notes>('PUT', R(id) + '/notes', undefined, n),
  summary: (id: string, s?: AbortSignal) => get<Summary>(R(id) + '/summary', undefined, s),
  ticks: (id: string, start: number, end: number, s?: AbortSignal) => get<TickRow[]>(R(id) + '/ticks', { start, end }, s),
  scope: (id: string, t: number, s?: AbortSignal) => get<ScopeInfo>(R(id) + '/scope', { t }, s),
  locals: (id: string, t: number, s?: AbortSignal) => get<LocalVar[]>(R(id) + '/locals', { t }, s),
  strings: (id: string, scope: 'main' | 'all', min: number, s?: AbortSignal) =>
    get<StringsResp>(R(id) + '/strings', { scope, min }, s),
  sourceAt: (id: string, t: number, s?: AbortSignal) => get<SourcePos>(R(id) + '/source/at', { t }, s),
  sourceOf: (id: string, addr: bigint) =>
    get<{ file: string | null; name: string | null; line: number | null }>(R(id) + '/source/of', { addr: '0x' + addr.toString(16) }),
  sourceFiles: (id: string, s?: AbortSignal) => get<SourceFileRef[]>(R(id) + '/source/files', undefined, s),
  sourceFile: (id: string, file: string, s?: AbortSignal) => get<SourceFile>(R(id) + '/source/file', { file }, s),
  sourceProvide: (id: string, file: string, path: string) =>
    request<{ ok: boolean }>('POST', R(id) + '/source/provide', undefined, { file, path }),
  sourceGoto: (id: string, file: string, line: number, t: number, d: 1 | -1) =>
    get<{ t: number | null }>(R(id) + '/source/goto', { file, line, t, d }),
  sourcePick: (id: string, file: string, line: number, t: number, d: 1 | -1) =>
    get<{ t: number | null; wrapped?: boolean; call?: string | null }>(R(id) + '/source/pick', { file, line, t, d }),
  sourceStep: (id: string, t: number, d: 1 | -1, into: boolean) =>
    get<{ t: number }>(R(id) + '/source/step', { t, d, into: into ? 'true' : 'false' }),
  breakpointsNext: (id: string, t: number, d: 1 | -1, bps: ({ id: string; addr: string } | { id: string; file: string; line: number })[]) =>
    request<{ t: number | null; id?: string }>('POST', R(id) + '/breakpoints/next', undefined, { t, d, bps }),
  setSourceDirs: (dirs: string[]) => request<{ dirs: string[] }>('PUT', '/sources', undefined, { dirs }),
  folders: () => get<{ roots: string[] }>('/folders'),
  setFolders: (roots: string[]) => request<{ roots: string[]; runs: number }>('PUT', '/folders', undefined, { roots }),
  listing: (id: string, t: number, s?: AbortSignal) => get<Listing | Missing>(R(id) + '/listing', { t }, s),
  scopeRows: (id: string, uid: number, offset: number, limit: number, s?: AbortSignal) =>
    get<TickRow[]>(R(id) + `/scope/${uid}/rows`, { offset, limit }, s),
  scopeStep: (id: string, t: number, d: number, n = 1) => get<{ t: number }>(R(id) + '/scope_step', { t, d, n }),
  state: (id: string, t: number, s?: AbortSignal) => get<StateResp>(R(id) + '/state', { t }, s),
  mem: (id: string, t: number, addr: bigint, n: number, s?: AbortSignal) => get<MemResp>(R(id) + '/mem', { t, addr: '0x' + addr.toString(16), n }, s),
  writer: (id: string, t: number, addr: bigint, s?: AbortSignal) => get<Writer>(R(id) + '/writer', { t, addr: '0x' + addr.toString(16) }, s),
  nav: (id: string, t: number, dir: 'next' | 'prev', kind?: string, name?: string) => get<{ t: number | null }>(R(id) + '/nav', { t, dir, kind, name }),
  sym: (id: string, addr: bigint, t?: number) => get<{ sym: string | Missing; kind: string }>(R(id) + '/sym', { addr: '0x' + addr.toString(16), t }),
  resolve: (id: string, name: string, t?: number) => get<{ addr: Int | Missing }>(R(id) + '/resolve', { name, t }),
  symsearch: (id: string, q: string, s?: AbortSignal) =>
    get<SymGroup[]>(R(id) + '/symsearch', { q }, s),
  find: (id: string, p: Params, s?: AbortSignal) => get<Hit[] | Missing>(R(id) + '/find', p, s),
  where: (id: string, expr: string, s?: AbortSignal) => get<[number, number][] | Missing>(R(id) + '/where', { expr }, s),
  when: (id: string, addr: bigint, size: number, value: bigint, s?: AbortSignal) =>
    get<number[] | Missing>(R(id) + '/when', { addr: '0x' + addr.toString(16), size, value: '0x' + value.toString(16) }, s),
  bytes: (id: string, p: { hex?: string; text?: string }, s?: AbortSignal) => get<{ addr: Int; from: number; to: number }[] | Missing>(R(id) + '/bytes', p, s),
  io: (id: string, t: number, s?: AbortSignal) => get<IoState>(R(id) + '/io', { t }, s),
  stack: (id: string, t: number, s?: AbortSignal) => get<Frame[] | Missing>(R(id) + '/stack', { t }, s),
  setSlotName: (id: string, body: { func: string; cfa_off: number; size: number; name: string; type?: string | null }) =>
    request<unknown>('POST', R(id) + '/stack/names', undefined, body),
  heap: (id: string, t: number, s?: AbortSignal) => get<HeapState | Missing>(R(id) + '/heap', { t }, s),
  heapHistory: (id: string, s?: AbortSignal) => get<HeapHistory | Missing>(R(id) + '/heap/history', undefined, s),
  structs: (id: string, s?: AbortSignal) => get<StructDef[]>(R(id) + '/structs', undefined, s),
  defineStruct: (id: string, source: string) => request<unknown>('POST', R(id) + '/structs', undefined, { source }),
  removeStruct: (id: string, name: string) => request<unknown>('DELETE', R(id) + '/structs/' + encodeURIComponent(name)),
  struct: (id: string, type: string, addr: bigint, t: number, s?: AbortSignal) =>
    get<StructView | Missing>(R(id) + '/struct', { type, addr: '0x' + addr.toString(16), t }, s),
  flowBack: (id: string, t: number, loc: string, follow: string, s?: AbortSignal) => get<FlowNode | Missing>(R(id) + '/flow/back', { t, loc, follow }, s),
  flowFwd: (id: string, t: number, loc: string, follow: string, s?: AbortSignal) => get<FlowFwd | Missing>(R(id) + '/flow/fwd', { t, loc, follow }, s),
  operand: (id: string, i: number, k: number, s?: AbortSignal) => get<OperandFlow | Missing>(R(id) + '/operand', { i, k }, s),
  crash: (id: string, s?: AbortSignal) => get<Record<string, unknown> | Missing | null>(R(id) + '/crash', undefined, s),
  events: (id: string, s?: AbortSignal) => get<NotableEvent[]>(R(id) + '/events', undefined, s),
  rop: (id: string, s?: AbortSignal) => get<Record<string, unknown>[] | Missing>(R(id) + '/rop', undefined, s),
  fsbCalls: (id: string, s?: AbortSignal) => get<{ i: number; name: string }[] | Missing>(R(id) + '/fsb', undefined, s),
  fsb: (id: string, i: number, s?: AbortSignal) => get<FsbView | Missing>(R(id) + '/fsb', { i }, s),
  shellcode: (id: string, s?: AbortSignal) => get<Record<string, unknown> | Missing>(R(id) + '/shellcode', undefined, s),
  files: (id: string, s?: AbortSignal) => get<FileRef[]>(R(id) + '/files', undefined, s),
  report: (id: string, s?: AbortSignal) => request<string>('GET', R(id) + '/report', undefined, undefined, s, true),
  compare: (a: string, b: string, s?: AbortSignal) => get<RunCompare | Missing>('/compare', { a, b }, s),
  comparePoint: (a: string, b: string, ta: number, tb: number, s?: AbortSignal) => get<PointCompare | Missing>('/compare/point', { a, b, ta, tb }, s),
};
