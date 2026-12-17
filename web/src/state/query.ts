// Lazy data fetching with abort on key change and a small LRU cache.
import { useEffect, useRef, useState } from 'react';
import { setState } from './store';

const CACHE_MAX = 400;
const cache = new Map<string, unknown>();

function cacheGet(k: string): unknown {
  const v = cache.get(k);
  if (v !== undefined) { cache.delete(k); cache.set(k, v); }
  return v;
}

function cachePut(k: string, v: unknown): void {
  cache.set(k, v);
  if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value as string);
}

// mounted queries, so invalidate() can make the ones showing a dropped key fetch it again
const live = new Set<{ key: () => string | null; bump: () => void }>();

/** Drop cached answers whose key starts with prefix; mounted queries on such a key fetch again. */
export function invalidate(prefix: string): void {
  for (const k of [...cache.keys()]) if (k.startsWith(prefix)) cache.delete(k);
  for (const q of live) { const k = q.key(); if (k && k.startsWith(prefix)) q.bump(); }
}

export interface Query<T> {
  data: T | undefined;     // last good data (kept while the next key loads)
  error: string | null;
  loading: boolean;
  stale: boolean;          // data belongs to a previous key
  reload: () => void;
}

/**
 * Fetch `fn` whenever `key` changes (null = idle). Responses of superseded keys are aborted
 * and ignored. `delay` debounces rapid key changes (e.g. scrubbing t).
 */
export function useQuery<T>(key: string | null, fn: (signal: AbortSignal) => Promise<T>,
                            opts: { delay?: number; cache?: boolean } = {}): Query<T> {
  const { delay = 0, cache: useCache = true } = opts;
  const [res, setRes] = useState<{ key: string | null; data: T | undefined; error: string | null; loading: boolean; errorKey?: string | null }>(() => {
    const hit = key && useCache ? cacheGet(key) as T | undefined : undefined;
    return { key, data: hit, error: null, loading: !!key && hit === undefined };
  });
  const [nonce, setNonce] = useState(0);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const keyRef = useRef(key);
  keyRef.current = key;
  useEffect(() => {
    const me = { key: () => keyRef.current, bump: () => setNonce((n) => n + 1) };
    live.add(me);
    return () => { live.delete(me); };
  }, []);

  useEffect(() => {
    if (!key) { setRes({ key, data: undefined, error: null, loading: false }); return; }
    if (useCache) {        // reload() removed its own key from the cache, so that one is fetched
      const hit = cacheGet(key) as T | undefined;
      if (hit !== undefined) { setRes({ key, data: hit, error: null, loading: false }); return; }
    }
    const ctl = new AbortController();
    let counted = false;
    setRes((r) => ({ ...r, loading: true }));
    const timer = setTimeout(() => {
      counted = true;
      setState((s) => ({ pending: s.pending + 1 }));
      fnRef.current(ctl.signal).then((data) => {
        if (ctl.signal.aborted) return;
        if (useCache) cachePut(key, data);
        setRes({ key, data, error: null, loading: false });
      }, (e: unknown) => {
        if (ctl.signal.aborted || (e as Error)?.name === 'AbortError') return;
        // keep the previous key with the old data, so it stays marked stale next to the error
        setRes((r) => ({ key: r.key, data: r.data, error: String((e as Error)?.message || e), loading: false, errorKey: key }));
      }).finally(() => {
        if (counted) { counted = false; setState((s) => ({ pending: Math.max(0, s.pending - 1) })); }
      });
    }, delay);
    return () => {
      clearTimeout(timer);
      ctl.abort();
      if (counted) setState((s) => ({ pending: Math.max(0, s.pending - 1) }));
      counted = false;
    };
  }, [key, nonce]); // eslint-disable-line react-hooks/exhaustive-deps

  return {
    data: res.data, error: res.key === key || res.errorKey === key ? res.error : null, loading: res.loading,
    stale: res.key !== key, reload: () => { if (key) cache.delete(key); setNonce((n) => n + 1); },
  };
}
