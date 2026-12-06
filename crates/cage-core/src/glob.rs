/// Unified zero-recursion glob matching engine shared across `git_gate`, `audit`, `diet`, `cost`, and `policy`.
///
/// All matchers run in polynomial time $O(|P| \cdot |T|)$ without recursion, preventing catastrophic
/// backtracking on adversarial repeated `**` patterns and avoiding single-`*` backtrack clobbering.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct GlobOptions {
    pub case_insensitive: bool,
    pub support_question: bool,
}

impl GlobOptions {
    pub(crate) const EXACT_STAR_ONLY: Self = Self {
        case_insensitive: false,
        support_question: false,
    };

    pub(crate) const CI_STAR_QUESTION: Self = Self {
        case_insensitive: true,
        support_question: true,
    };

    pub(crate) const PLATFORM_PATH: Self = Self {
        case_insensitive: cfg!(target_os = "macos"),
        support_question: true,
    };
}

#[inline]
fn char_eq(a: char, b: char, case_insensitive: bool) -> bool {
    if case_insensitive {
        a.eq_ignore_ascii_case(&b)
    } else {
        a == b
    }
}

/// Flat glob matcher where `*` matches any character sequence (including `/`) and optionally `?` matches any single char.
pub(crate) fn glob_match_flat(pattern: &str, text: &str, opts: GlobOptions) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len()
            && ((opts.support_question && p[pi] == '?')
                || (p[pi] != '*' && char_eq(p[pi], t[ti], opts.case_insensitive)))
        {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Segment-level path glob matcher (used by `.gitignore` matching):
/// `**` matches zero or more path segments; other segments are matched with `glob_match_flat`.
pub(crate) fn glob_match_path_segments(pattern: &str, t_segs: &[&str], opts: GlobOptions) -> bool {
    let mut p_segs: Vec<&str> = Vec::new();
    for seg in pattern.split('/').filter(|s| !s.is_empty()) {
        if seg == "**" && p_segs.last() == Some(&"**") {
            continue;
        }
        p_segs.push(seg);
    }
    let tn = t_segs.len();
    let mut dp = vec![false; tn + 1];
    dp[0] = true;
    for &p in &p_segs {
        let mut next = vec![false; tn + 1];
        if p == "**" {
            let mut seen_true = false;
            for j in 0..=tn {
                if dp[j] {
                    seen_true = true;
                }
                next[j] = seen_true;
            }
        } else {
            for j in 0..tn {
                if dp[j] && glob_match_flat(p, t_segs[j], opts) {
                    next[j + 1] = true;
                }
            }
        }
        dp = next;
        if !dp.iter().any(|&b| b) {
            return false;
        }
    }
    dp[tn]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathToken {
    /// `**/` — matches zero or more complete directory prefixes (empty or ending with `/`).
    GlobStarDir,
    /// `**` (not followed by `/`) — matches zero or more characters including `/`.
    GlobStarAny,
    /// `*` — matches zero or more non-`/` characters.
    Star,
    /// `?` — matches one non-`/` character.
    AnyNonSlash,
    /// Exact literal character.
    Lit(char),
}

fn tokenize_path_pattern(pattern: &str, opts: GlobOptions) -> Vec<PathToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens: Vec<PathToken> = Vec::with_capacity(chars.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '*' {
            let start = i;
            while i < chars.len() && chars[i] == '*' {
                i += 1;
            }
            let star_count = i - start;
            if star_count >= 2 {
                if i < chars.len() && chars[i] == '/' {
                    i += 1;
                    if !matches!(tokens.last(), Some(PathToken::GlobStarDir | PathToken::GlobStarAny)) {
                        tokens.push(PathToken::GlobStarDir);
                    }
                } else if !matches!(tokens.last(), Some(PathToken::GlobStarAny)) {
                    tokens.push(PathToken::GlobStarAny);
                }
            } else if !matches!(tokens.last(), Some(PathToken::Star | PathToken::GlobStarAny)) {
                tokens.push(PathToken::Star);
            }
        } else if opts.support_question && chars[i] == '?' {
            tokens.push(PathToken::AnyNonSlash);
            i += 1;
        } else {
            tokens.push(PathToken::Lit(chars[i]));
            i += 1;
        }
    }
    tokens
}

/// Path-aware glob matcher using 1D DP (`*` does not cross `/`, `**/` matches 0+ dir levels,
/// `**` matches 0+ chars including `/`). Guaranteed $O(|P| \cdot |T|)$ with zero recursion.
pub(crate) fn glob_match_path(pattern: &str, text: &str, opts: GlobOptions) -> bool {
    let tokens = tokenize_path_pattern(pattern, opts);
    let t: Vec<char> = text.chars().collect();
    let tn = t.len();
    let mut dp = vec![false; tn + 1];
    dp[0] = true;

    for tok in tokens {
        let mut next = vec![false; tn + 1];
        match tok {
            PathToken::GlobStarDir => {
                let mut active = false;
                for j in 0..=tn {
                    if dp[j] {
                        active = true;
                        next[j] = true;
                    } else if active && j > 0 && t[j - 1] == '/' {
                        next[j] = true;
                    }
                }
            }
            PathToken::GlobStarAny => {
                let mut active = false;
                for j in 0..=tn {
                    if dp[j] {
                        active = true;
                    }
                    next[j] = active;
                }
            }
            PathToken::Star => {
                let mut active = false;
                for j in 0..=tn {
                    if dp[j] {
                        active = true;
                    } else if j > 0 && t[j - 1] == '/' {
                        active = false;
                    }
                    next[j] = active;
                }
            }
            PathToken::AnyNonSlash => {
                for j in 0..tn {
                    if dp[j] && t[j] != '/' {
                        next[j + 1] = true;
                    }
                }
            }
            PathToken::Lit(c) => {
                for j in 0..tn {
                    if dp[j] && char_eq(c, t[j], opts.case_insensitive) {
                        next[j + 1] = true;
                    }
                }
            }
        }
        dp = next;
        if !dp.iter().any(|&b| b) {
            return false;
        }
    }
    dp[tn]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_match_path_handles_mixed_globstar_and_single_star_without_backtrack_bugs() {
        let opts = GlobOptions::EXACT_STAR_ONLY;
        // Previously false-negative when single `*` clobbered outer `**` state
        assert!(glob_match_path("**/foo*bar", "x/foo1/foo2bar", opts));
        assert!(glob_match_path("**/foo*bar", "foo1bar", opts));
        assert!(!glob_match_path("**/foo*bar", "x/foo1/baz2bar", opts));
        assert!(glob_match_path("a/**/b", "a/b", opts));
        assert!(glob_match_path("a/**/b", "a/x/y/b", opts));
        assert!(!glob_match_path("a/**/b", "a/xb", opts));
        assert!(glob_match_path("src/*.rs", "src/lib.rs", opts));
        assert!(!glob_match_path("src/*.rs", "src/sub/lib.rs", opts));
        assert!(glob_match_path("src/**", "src/sub/deep/lib.rs", opts));
    }

    #[test]
    fn glob_match_path_is_polynomial_on_adversarial_repeated_globstars() {
        let pat = format!("{}target.txt", "**/".repeat(80));
        let text = format!("{}miss.txt", "dir/".repeat(80));
        let started = std::time::Instant::now();
        assert!(!glob_match_path(&pat, &text, GlobOptions::EXACT_STAR_ONLY));
        assert!(
            started.elapsed().as_millis() < 200,
            "glob_match_path took too long: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn glob_match_flat_supports_case_insensitive_and_question_mark() {
        assert!(glob_match_flat(
            "github::delete_?",
            "GitHub::DELETE_x",
            GlobOptions::CI_STAR_QUESTION
        ));
        assert!(!glob_match_flat(
            "github::delete_?",
            "GitHub::DELETE_xy",
            GlobOptions::CI_STAR_QUESTION
        ));
        assert!(glob_match_flat(
            "claude-*-sonnet*",
            "claude-3-5-sonnet-20241022",
            GlobOptions::EXACT_STAR_ONLY
        ));
    }
}
