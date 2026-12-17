// C syntax highlighting with Shiki (TextMate grammar, JS regex engine: no WASM), loaded on first use.
// The theme's "colors" are our class names, so the colors themselves stay in styles.css (dark/light).
import type { HighlighterCore, ThemeRegistrationRaw } from 'shiki/core';

const CLS = ['t-com', 't-str', 't-num', 't-pre', 't-kw', 't-type', 't-fn', 't-const'] as const;
// Shiki needs color-like strings: #00000N stands for CLS[N - 1]
const C = (cls: (typeof CLS)[number]) => '#' + String(CLS.indexOf(cls) + 1).padStart(6, '0');

const THEME: ThemeRegistrationRaw = {
  name: 'pwnix',
  type: 'dark',
  settings: [
    { settings: { foreground: '#000000' } },
    { scope: ['comment', 'punctuation.definition.comment'], settings: { foreground: C('t-com') } },
    { scope: ['string', 'constant.character', 'punctuation.definition.string'], settings: { foreground: C('t-str') } },
    { scope: ['constant.character.escape', 'constant.other.placeholder'], settings: { foreground: C('t-const') } },
    { scope: ['constant.numeric'], settings: { foreground: C('t-num') } },
    { scope: ['meta.preprocessor', 'keyword.control.directive', 'punctuation.definition.directive',
              'entity.name.function.preprocessor'],
      settings: { foreground: C('t-pre') } },
    { scope: ['keyword', 'storage.modifier', 'keyword.operator.sizeof', 'keyword.operator.alignof'], settings: { foreground: C('t-kw') } },
    { scope: ['keyword.operator', 'punctuation', 'storage.modifier.array.bracket'], settings: { foreground: '#000000' } },
    { scope: ['meta.preprocessor.include string', 'meta.preprocessor.include punctuation.definition.string'],
      settings: { foreground: C('t-str') } },
    { scope: ['storage.type', 'support.type', 'entity.name.type'], settings: { foreground: C('t-type') } },
    { scope: ['entity.name.function', 'support.function'], settings: { foreground: C('t-fn') } },
    { scope: ['constant.language', 'support.constant', 'variable.other.enummember'], settings: { foreground: C('t-const') } },
  ],
};

let ready: Promise<HighlighterCore> | null = null;

function highlighter(): Promise<HighlighterCore> {
  ready ??= (async () => {
    const [{ createHighlighterCore }, { createJavaScriptRegexEngine }, c] = await Promise.all([
      import('shiki/core'), import('shiki/engine/javascript'), import('shiki/langs/c.mjs')]);
    return createHighlighterCore({ themes: [THEME], langs: [c.default], engine: createJavaScriptRegexEngine() });
  })();
  ready.catch(() => { ready = null; });
  return ready;
}

function esc(s: string): string { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

/** Lines of C as HTML (one string per line). Very large files are left plain. */
export async function highlightC(lines: string[]): Promise<string[]> {
  if (lines.length > 50000) return lines.map(esc);
  const h = await highlighter();
  const { tokens } = h.codeToTokens(lines.join('\n'), { lang: 'c', theme: 'pwnix' });
  return lines.map((_, k) => (tokens[k] ?? []).map((tk) => {
    const n = parseInt((tk.color ?? '#0').slice(1, 7), 16);
    const cls = n >= 1 && n <= CLS.length ? CLS[n - 1] : null;
    const text = esc(tk.content);
    return cls ? `<span class="${cls}">${text}</span>` : text;
  }).join(''));
}
