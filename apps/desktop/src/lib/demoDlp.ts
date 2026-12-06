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

const DEMO_SECRET_KEY_RE =
  /(?:^|[^A-Za-z0-9])(sk-(?:ant|proj|svcacct|or-v\d+)-[A-Za-z0-9_-]{6,}|gh[pous]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9_]{16,}|AIza[0-9A-Za-z_-]{20,}|xox[bpas]-[0-9A-Za-z-]{10,}|(?:sk|rk)_live_[0-9A-Za-z_]{16,}|(?:AKIA|ASIA)[0-9A-Z]{12,})(?:$|[^A-Za-z0-9_-])/i;
const DEMO_PEM_RE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/; // cage-allow-secret
const DEMO_JWT_RE = /(?:^|[^A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}/;
const DEMO_DB_URI_RE =
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps):\/\/[^:\s/@"']+:([^@\s"']{4,})@/i;
const DEMO_ENV_PWD_RE =
  /\b(?:PGPASSWORD|MYSQL_PWD|DB_PASSWORD)\s*=\s*["']?([^\s"';,}{)\]&()\\$]{6,})["']?/i;
const DEMO_INLINE_BEARER_RE =
  /(Authorization:\s*Bearer\s+|(?:api[_-]?keys?|access[_-]?tokens?|auth[_-]?tokens?|secret[_-]?keys?|client[_-]?secrets?|private[_-]?keys?|bearer[_-]?tokens?|secret|token|password)\s*[:=]\s*)([^\s'"]{6,})/i;

export function maskDemoSecret(raw: string): string {
  return raw.length <= 8 ? "••••" : `${raw.slice(0, 4)}••••${raw.slice(-4)}`;
}

export interface DemoDlpHit {
  rule_id: "CAGE-010" | "CAGE-011" | "CAGE-012";
  reason: string;
  matched_excerpt: string;
}

export function matchDemoSecretDlp(text: string): DemoDlpHit | null {
  const keyMatch = text.match(DEMO_SECRET_KEY_RE);
  const genericSk = keyMatch ? keyMatch[1] : findOpenAiGenericSecret(text);
  if (genericSk) {
    return {
      rule_id: "CAGE-010",
      reason: "检测到 AI 或云服务密钥，已触发密钥防泄露阻断。",
      matched_excerpt: maskDemoSecret(genericSk),
    };
  }
  if (DEMO_PEM_RE.test(text)) {
    return {
      rule_id: "CAGE-011",
      reason: "检测到私钥块，已触发密钥防泄露阻断。",
      matched_excerpt: "-----BEGIN … PRIVATE KEY-----", // cage-allow-secret
    };
  }
  const jwtMatch = text.match(DEMO_JWT_RE);
  if (jwtMatch) {
    return {
      rule_id: "CAGE-011",
      reason: "检测到完整 JWT 令牌，已触发密钥防泄露阻断。",
      matched_excerpt: maskDemoSecret(jwtMatch[0]),
    };
  }
  const dbUriMatch = text.match(DEMO_DB_URI_RE);
  if (dbUriMatch) {
    return {
      rule_id: "CAGE-012",
      reason: "检测到含明文密码的数据库连接串，已触发密钥防泄露阻断。",
      matched_excerpt: maskDemoSecret(dbUriMatch[1]),
    };
  }
  const envPwdMatch = text.match(DEMO_ENV_PWD_RE);
  if (envPwdMatch) {
    return {
      rule_id: "CAGE-012",
      reason: "检测到环境变量明文密码赋值，已触发密钥防泄露阻断。",
      matched_excerpt: maskDemoSecret(envPwdMatch[1]),
    };
  }
  const bearerMatch = text.match(DEMO_INLINE_BEARER_RE);
  if (bearerMatch) {
    return {
      rule_id: "CAGE-012",
      reason: "检测到内联凭据赋值，已触发密钥防泄露阻断。",
      matched_excerpt: `${bearerMatch[1]}${maskDemoSecret(bearerMatch[2])}`,
    };
  }
  const headerBearer = text.match(/\b(Bearer\s+)([A-Za-z0-9._~+/=-]{16,})/i);
  if (headerBearer) {
    return {
      rule_id: "CAGE-012",
      reason: "检测到 Bearer 令牌，已触发密钥防泄露阻断。",
      matched_excerpt: `${headerBearer[1]}${maskDemoSecret(headerBearer[2])}`,
    };
  }
  return null;
}

export function containsDemoSecret(text: string): boolean {
  return matchDemoSecretDlp(text) !== null;
}
