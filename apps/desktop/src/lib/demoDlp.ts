export const IS_TAURI = typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export const IS_DEMO =
  !IS_TAURI &&
  typeof window !== "undefined" &&
  new URLSearchParams(window.location.search).get("demo") === "1";

export function downloadTextFile(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const isGlobalMemoryPath = (p?: string | null): boolean =>
  p === "__cage_global_memory__" || p === "__global__";

function isHighEntropyAlphaToken(s: string): boolean {
  if (s.length < 20 || s.includes("_") || !/^[A-Za-z]+$/.test(s)) return false;
  let upper = 0;
  let lower = 0;
  let transitions = 0;
  const distinct = new Set<string>();
  const counts = new Map<string, number>();
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    const isUp = ch >= "A" && ch <= "Z";
    if (isUp) upper++;
    else lower++;
    if (i > 0) {
      const prevUp = s[i - 1] >= "A" && s[i - 1] <= "Z";
      if (isUp !== prevUp) transitions++;
    }
    distinct.add(ch);
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  if (upper < 6 || lower < 6 || transitions < 6 || distinct.size < 14) return false;
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    entropy += -p * Math.log2(p);
  }
  return entropy >= 3.8;
}

function alnumClassTransitions(s: string): number {
  const classOf = (ch: string): number => {
    if (ch >= "A" && ch <= "Z") return 1;
    if (ch >= "a" && ch <= "z") return 2;
    if (ch >= "0" && ch <= "9") return 3;
    return 0;
  };
  let count = 0;
  for (let i = 1; i < s.length; i++) {
    const a = classOf(s[i - 1]);
    const b = classOf(s[i]);
    if (a !== 0 && b !== 0 && a !== b) count++;
  }
  return count;
}

function letterDigitTransitions(s: string): number {
  const isAlpha = (ch: string) => (ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z");
  const isDigit = (ch: string) => ch >= "0" && ch <= "9";
  let count = 0;
  for (let i = 1; i < s.length; i++) {
    if ((isAlpha(s[i - 1]) && isDigit(s[i])) || (isDigit(s[i - 1]) && isAlpha(s[i]))) {
      count++;
    }
  }
  return count;
}

function hasHyphenatedSkSecretSignal(rest: string): boolean {
  const compact = rest.replace(/[-_]/g, "");
  if (isHighEntropyAlphaToken(rest) || isHighEntropyAlphaToken(compact)) return true;
  const segs = rest.split(/[-_]/);
  for (const seg of segs) {
    if (isHighEntropyAlphaToken(seg)) return true;
    const hasUpper = /[A-Z]/.test(seg);
    const hasLower = /[a-z]/.test(seg);
    const hasDigit = /\d/.test(seg);
    const hasAlpha = hasUpper || hasLower;
    if (
      (seg.length >= 8 && hasUpper && hasLower && hasDigit && alnumClassTransitions(seg) >= 3) ||
      (seg.length >= 12 &&
        hasAlpha &&
        hasDigit &&
        (seg.length >= 20 || /^[0-9A-Fa-f]+$/.test(seg) || letterDigitTransitions(seg) >= 2))
    ) {
      return true;
    }
  }
  const compactHasAlpha = /[A-Za-z]/.test(compact);
  const compactHasDigit = /\d/.test(compact);
  if (compact.length >= 20 && compactHasAlpha && compactHasDigit && /^[0-9A-Fa-f]+$/.test(compact)) {
    return true;
  }
  return segs.filter((seg) => letterDigitTransitions(seg) >= 2).length >= 2;
}

export function findOpenAiGenericSecret(text: string): string | null {
  const re = /(?:^|[^A-Za-z0-9])(sk-[A-Za-z0-9_-]{13,})\b/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const full = m[0];
    const tok = m[1];
    if (/^sk-(?:ant|proj|svcacct|or-v\d+)-/i.test(tok)) continue;
    const hyphenPrefixed = full.startsWith("-");
    const rest = tok.slice(3);
    if (hyphenPrefixed && rest.includes("-") && !hasHyphenatedSkSecretSignal(rest)) {
      continue;
    }
    return tok;
  }
  return null;
}
