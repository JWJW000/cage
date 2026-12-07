use super::pricing::{file_mtime_utc, parse_timestamp_utc, project_name_from_claude_path, short_project_name};
use super::UsageEvent;
pub(super) use crate::system::{
    open_regular_nofollow as open_cost_file_nofollow,
    read_file_capped_nofollow as read_cost_file_capped_nofollow,
};
use chrono::{DateTime, FixedOffset, Local, NaiveDate, Offset, TimeZone, Utc};
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

pub(super) const MAX_COST_JSON_BYTES: usize = 16 * 1024 * 1024;
pub(super) const MAX_COST_LINE_BYTES: usize = 8 * 1024 * 1024;

/// Lock-free per-worker local-date cache bucketed by 30-minute UTC intervals.
/// Every IANA DST transition occurs on a `:00` or `:30` boundary, so caching `(utc_secs / 1800, offset)`
/// is 100% DST-exact while avoiding macOS `localtime_r` global mutex contention across worker threads.
#[derive(Default)]
pub(super) struct LocalDateCache {
    last_half_hour: Option<i64>,
    last_offset: Option<FixedOffset>,
}

impl LocalDateCache {
    #[inline]
    pub(super) fn date_naive(&mut self, ts: DateTime<Utc>) -> NaiveDate {
        let bucket = ts.timestamp().div_euclid(1800);
        let offset = if self.last_half_hour == Some(bucket) {
            self.last_offset
        } else {
            let off = ts.with_timezone(&Local).offset().fix();
            self.last_half_hour = Some(bucket);
            self.last_offset = Some(off);
            Some(off)
        };
        match offset {
            Some(off) => ts.with_timezone(&off).date_naive(),
            None => ts.with_timezone(&Local).date_naive(),
        }
    }
}

#[inline]
pub(super) fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    let nlen = needle.len();
    if nlen == 0 {
        return true;
    }
    if nlen > haystack.len() {
        return false;
    }
    let anchor_idx = needle
        .iter()
        .rposition(|&b| b != b'"' && b != b':')
        .unwrap_or(nlen - 1);
    let anchor = needle[anchor_idx];
    let mut start = anchor_idx;
    let end = haystack.len() - (nlen - 1 - anchor_idx);
    while start < end {
        let Some(rel) = haystack[start..end].iter().position(|&b| b == anchor) else {
            return false;
        };
        let cand_start = start + rel - anchor_idx;
        if &haystack[cand_start..cand_start + nlen] == needle {
            return true;
        }
        start += rel + 1;
    }
    false
}

/// Fast O(1) prefix filter for OMP JSONL lines whose top-level `"type"` is printed first.
/// Returns `true` ONLY when the line is guaranteed to be ignored by `parse_omp_jsonl`
/// (i.e. neither `session`, `model_change`, nor an assistant `message`).
#[inline]
fn is_ignorable_omp_prefix(raw: &[u8]) -> bool {
    if let Some(rest) = raw.strip_prefix(b"{\"type\":\"") {
        if let Some(end) = rest.iter().take(32).position(|&b| b == b'"') {
            let typ = &rest[..end];
            if typ != b"message" && typ != b"session" && typ != b"model_change" {
                return true;
            }
            if typ == b"message" {
                let head = &raw[..raw.len().min(320)];
                if bytes_contains(head, b"\"message\":{\"role\":\"toolResult\"")
                    || bytes_contains(head, b"\"message\":{\"role\":\"user\"")
                {
                    return true;
                }
            }
        }
    }
    false
}

#[inline]
fn is_ignorable_codex_prefix(raw: &[u8]) -> bool {
    let head = &raw[..raw.len().min(128)];
    bytes_contains(head, b"\"type\":\"response_item\"")
}

#[inline]
pub(super) fn read_bounded_line_bytes<R: BufRead>(
    reader: &mut R,
    raw: &mut Vec<u8>,
    max_bytes: usize,
) -> Option<bool> {
    crate::transcripts::read_bounded_line(reader, raw, max_bytes).ok()?
}

#[inline]
pub(super) fn bytes_as_cow_str(raw: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(raw) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => String::from_utf8_lossy(raw),
    }
}

/// Lenient `Option<u64>` matching `serde_json::Value::as_u64()` (ignores non-integer/negative types).
#[derive(Default)]
pub(super) struct LenientU64(pub(super) Option<u64>);

impl<'de> Deserialize<'de> for LenientU64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = LenientU64;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any json value")
            }
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(LenientU64(Some(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(LenientU64(u64::try_from(v).ok()))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LenientU64(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(LenientU64(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(LenientU64(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Lenient `Option<Cow<'a, str>>` matching `serde_json::Value::as_str()` (ignores non-string types).
#[derive(Default)]
pub(super) struct LenientStr<'a>(pub(super) Option<Cow<'a, str>>);

impl<'a> LenientStr<'a> {
    #[inline]
    pub(super) fn as_deref(&self) -> Option<&str> {
        self.0.as_deref()
    }
}

impl<'de: 'a, 'a> Deserialize<'de> for LenientStr<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = LenientStr<'de>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any json value")
            }
            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(LenientStr(Some(Cow::Borrowed(v))))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(LenientStr(Some(Cow::Owned(v.to_string()))))
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(LenientStr(Some(Cow::Owned(v))))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LenientStr(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(LenientStr(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(LenientStr(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Lenient timestamp matching `parse_optional_timestamp_value_utc` without allocating `serde_json::Value`.
#[derive(Default)]
pub(super) struct FlexibleTimestamp(pub(super) Option<DateTime<Utc>>);

impl<'de> Deserialize<'de> for FlexibleTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = FlexibleTimestamp;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("timestamp string or number")
            }
            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E> {
                let dt = parse_timestamp_utc(Some(s))
                    .or_else(|| s.trim().parse::<i64>().ok().and_then(epoch_to_utc));
                Ok(FlexibleTimestamp(dt))
            }
            fn visit_i64<E>(self, n: i64) -> Result<Self::Value, E> {
                Ok(FlexibleTimestamp(epoch_to_utc(n)))
            }
            fn visit_u64<E>(self, n: u64) -> Result<Self::Value, E> {
                Ok(FlexibleTimestamp(i64::try_from(n).ok().and_then(epoch_to_utc)))
            }
            fn visit_f64<E>(self, f: f64) -> Result<Self::Value, E> {
                let dt = if f.is_finite() {
                    epoch_to_utc(f as i64)
                } else {
                    None
                };
                Ok(FlexibleTimestamp(dt))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(FlexibleTimestamp(None))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(FlexibleTimestamp(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(FlexibleTimestamp(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(FlexibleTimestamp(None))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(FlexibleTimestamp(None))
            }
        }
        deserializer.deserialize_any(V)
    }
}

/// Lenient object wrapper matching `Value::as_object()` (returns `None` on non-object JSON types).
pub(super) struct LenientObj<T>(pub(super) Option<T>);

impl<T> Default for LenientObj<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for LenientObj<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = LenientObj<T>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("optional json object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(de::value::MapAccessDeserializer::new(map)).map(|v| LenientObj(Some(v)))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LenientObj(None))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LenientObj(None))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LenientObj(None))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientObj(None))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LenientObj(None))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LenientObj(None))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LenientObj(None))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(LenientObj(None))
            }
        }
        deserializer.deserialize_any(V(std::marker::PhantomData))
    }
}

/// Reads a single line up to `max_bytes`. Returns `None` on EOF/error, `Some(true)` if the line
/// fit within `max_bytes`, or `Some(false)` if an oversized line was skipped to prevent OOM.
pub(super) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> Option<bool> {
    out.clear();
    let mut raw = Vec::new();
    match crate::transcripts::read_bounded_line(reader, &mut raw, max_bytes).ok()? {
        None => None,
        Some(false) => Some(false),
        Some(true) => {
            match std::str::from_utf8(&raw) {
                Ok(s) => out.push_str(s),
                Err(_) => out.push_str(&String::from_utf8_lossy(&raw)),
            }
            Some(true)
        }
    }
}

pub(super) fn split_model_names(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim();
    let norm = normalize_model_name(trimmed);
    let raw_opt = if !trimmed.is_empty() && trimmed != norm {
        Some(trimmed.to_string())
    } else {
        None
    };
    (norm, raw_opt)
}

#[derive(Deserialize)]
pub(super) struct ClaudeUsageFields {
    #[serde(default)]
    input_tokens: LenientU64,
    #[serde(default)]
    cache_creation_input_tokens: LenientU64,
    #[serde(default)]
    cache_read_input_tokens: LenientU64,
    #[serde(default)]
    output_tokens: LenientU64,
}

#[derive(Deserialize)]
pub(super) struct ClaudeMessageFields<'a> {
    #[serde(default, borrow)]
    id: LenientStr<'a>,
    #[serde(default, borrow)]
    model: LenientStr<'a>,
    #[serde(default)]
    usage: LenientObj<ClaudeUsageFields>,
}

#[derive(Deserialize)]
pub(super) struct ClaudeJsonlLine<'a> {
    #[serde(default, borrow)]
    cwd: LenientStr<'a>,
    #[serde(default)]
    timestamp: FlexibleTimestamp,
    #[serde(default, borrow, rename = "sessionId")]
    session_id: LenientStr<'a>,
    #[serde(default, borrow)]
    message: LenientObj<ClaudeMessageFields<'a>>,
}

#[derive(Deserialize)]
pub(super) struct ClaudeCwdOnlyLine<'a> {
    #[serde(default, borrow)]
    cwd: LenientStr<'a>,
}

pub(super) fn parse_claude_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(file) = open_cost_file_nofollow(path) else {
        return;
    };
    let mut reader = BufReader::with_capacity(128 * 1024, file);
    let fallback_project = project_name_from_claude_path(path);
    let file_session_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "claude-session".into());
    let mut session_cwd: Option<String> = None;
    let mut cached_mtime: Option<DateTime<Utc>> = None;
    let mut date_cache = LocalDateCache::default();

    let mut dedup: HashMap<String, UsageEvent> = HashMap::new();
    let mut raw = Vec::with_capacity(8 * 1024);
    let mut line_idx = 0usize;

    while let Some(ok_len) = read_bounded_line_bytes(&mut reader, &mut raw, MAX_COST_LINE_BYTES) {
        let cur_idx = line_idx;
        line_idx += 1;
        if !ok_len {
            continue;
        }

        let has_usage = bytes_contains(&raw, b"\"usage\"");
        if !has_usage {
            if session_cwd.is_none() && bytes_contains(&raw, b"\"cwd\"") {
                if let Ok(c) = serde_json::from_slice::<ClaudeCwdOnlyLine>(&raw) {
                    if let Some(cwd) = c.cwd.as_deref() {
                        if !cwd.is_empty() {
                            session_cwd = Some(short_project_name(cwd));
                        }
                    }
                } else {
                    let line = bytes_as_cow_str(&raw);
                    if let Ok(c) = serde_json::from_str::<ClaudeCwdOnlyLine>(&line) {
                        if let Some(cwd) = c.cwd.as_deref() {
                            if !cwd.is_empty() {
                                session_cwd = Some(short_project_name(cwd));
                            }
                        }
                    }
                }
            }
            continue;
        }

        let lossy_buf: String;
        let obj: ClaudeJsonlLine = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                lossy_buf = String::from_utf8_lossy(&raw).into_owned();
                match serde_json::from_str(&lossy_buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                }
            }
        };

        if let Some(cwd) = obj.cwd.as_deref() {
            if !cwd.is_empty() {
                session_cwd = Some(short_project_name(cwd));
            }
        }

        let Some(msg) = obj.message.0 else {
            continue;
        };
        let Some(usage) = msg.usage.0 else {
            continue;
        };

        let model = msg.model.as_deref().unwrap_or("unknown");
        if model == "<synthetic>" || model.is_empty() {
            continue;
        }

        let input_tokens = usage.input_tokens.0.unwrap_or(0);
        let cache_write_tokens = usage.cache_creation_input_tokens.0.unwrap_or(0);
        let cache_read_tokens = usage.cache_read_input_tokens.0.unwrap_or(0);
        let output_tokens = usage.output_tokens.0.unwrap_or(0);

        if input_tokens == 0 && cache_write_tokens == 0 && cache_read_tokens == 0 && output_tokens == 0 {
            continue;
        }

        let timestamp = obj
            .timestamp
            .0
            .unwrap_or_else(|| *cached_mtime.get_or_insert_with(|| file_mtime_utc(path)));
        let date = date_cache.date_naive(timestamp);

        let msg_id_opt = msg.id.0.filter(|s| !s.is_empty()).map(|s| s.into_owned());
        let dedup_id = msg_id_opt.as_ref().map(|id| format!("claude:{id}"));
        let key = msg_id_opt.unwrap_or_else(|| format!("line-{cur_idx}"));

        let session_id = obj
            .session_id
            .0
            .filter(|s| !s.is_empty())
            .map(|s| s.into_owned())
            .unwrap_or_else(|| file_session_id.clone());

        let project = session_cwd
            .clone()
            .unwrap_or_else(|| fallback_project.clone());

        let (norm_model, raw_model) = split_model_names(model);
        let candidate = UsageEvent {
            session_id,
            source: "Claude Code".to_string(),
            model: norm_model,
            raw_model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens,
            cache_read_tokens,
            output_tokens,
            dedup_id,
        };

        dedup
            .entry(key)
            .and_modify(|existing| {
                let old_sum = existing
                    .input_tokens
                    .saturating_add(existing.cache_write_tokens)
                    .saturating_add(existing.cache_read_tokens)
                    .saturating_add(existing.output_tokens);
                let new_sum = candidate
                    .input_tokens
                    .saturating_add(candidate.cache_write_tokens)
                    .saturating_add(candidate.cache_read_tokens)
                    .saturating_add(candidate.output_tokens);
                if new_sum >= old_sum {
                    *existing = candidate.clone();
                }
            })
            .or_insert(candidate);
    }

    out.extend(dedup.into_values());
}

#[derive(Deserialize)]
pub(super) struct CodexTotalUsage {
    #[serde(default)]
    input_tokens: LenientU64,
    #[serde(default)]
    cached_input_tokens: LenientU64,
    #[serde(default)]
    output_tokens: LenientU64,
}

#[derive(Deserialize)]
pub(super) struct CodexTokenInfo {
    #[serde(default)]
    total_token_usage: LenientObj<CodexTotalUsage>,
}

#[derive(Deserialize)]
pub(super) struct CodexPayload<'a> {
    #[serde(default, borrow, rename = "type")]
    kind: LenientStr<'a>,
    #[serde(default, borrow)]
    model: LenientStr<'a>,
    #[serde(default, borrow)]
    cwd: LenientStr<'a>,
    #[serde(default)]
    info: LenientObj<CodexTokenInfo>,
}

#[derive(Deserialize)]
pub(super) struct CodexJsonlLine<'a> {
    #[serde(default, borrow, rename = "type")]
    kind: LenientStr<'a>,
    #[serde(default)]
    timestamp: FlexibleTimestamp,
    #[serde(default, borrow)]
    payload: LenientObj<CodexPayload<'a>>,
}

pub(super) fn parse_codex_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(file) = open_cost_file_nofollow(path) else {
        return;
    };
    let mut reader = BufReader::with_capacity(128 * 1024, file);
    let session_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "codex-session".into());
    let mut cur_model = "codex-unknown".to_string();
    let mut cur_project = "codex".to_string();
    let mut cached_mtime: Option<DateTime<Utc>> = None;
    let mut date_cache = LocalDateCache::default();

    let mut prev_total_in = 0u64;
    let mut prev_total_cached = 0u64;
    let mut prev_total_out = 0u64;
    let mut raw = Vec::with_capacity(8 * 1024);

    while let Some(ok_len) = read_bounded_line_bytes(&mut reader, &mut raw, MAX_COST_LINE_BYTES) {
        if !ok_len {
            continue;
        }
        if is_ignorable_codex_prefix(&raw) {
            continue;
        }
        if !bytes_contains(&raw, b"token_count")
            && !bytes_contains(&raw, b"turn_context")
            && !bytes_contains(&raw, b"session_meta")
        {
            continue;
        }
        let lossy_buf: String;
        let obj: CodexJsonlLine = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                lossy_buf = String::from_utf8_lossy(&raw).into_owned();
                match serde_json::from_str(&lossy_buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                }
            }
        };

        let typ = obj.kind.as_deref().unwrap_or("");
        let Some(payload) = obj.payload.0 else {
            continue;
        };

        if typ == "session_meta" || typ == "turn_context" {
            if let Some(m) = payload.model.as_deref() {
                if !m.is_empty() {
                    cur_model = m.to_string();
                }
            }
            if let Some(cwd) = payload.cwd.as_deref() {
                if !cwd.is_empty() {
                    cur_project = short_project_name(cwd);
                }
            }
            continue;
        }

        if typ == "event_msg" && payload.kind.as_deref() == Some("token_count") {
            let Some(total_usage) = payload.info.0.and_then(|i| i.total_token_usage.0) else {
                continue;
            };

            let tot_in = total_usage.input_tokens.0.unwrap_or(0);
            let tot_cached = total_usage.cached_input_tokens.0.unwrap_or(0);
            let tot_out = total_usage.output_tokens.0.unwrap_or(0);

            if tot_in == prev_total_in && tot_cached == prev_total_cached && tot_out == prev_total_out
            {
                continue;
            }
            if tot_in < prev_total_in || tot_cached < prev_total_cached || tot_out < prev_total_out {
                prev_total_in = 0;
                prev_total_cached = 0;
                prev_total_out = 0;
            }

            let d_in_raw = tot_in.saturating_sub(prev_total_in);
            let d_cached = tot_cached.saturating_sub(prev_total_cached);
            let d_out = tot_out.saturating_sub(prev_total_out);
            let d_non_cached_in = d_in_raw.saturating_sub(d_cached);

            prev_total_in = tot_in;
            prev_total_cached = tot_cached;
            prev_total_out = tot_out;

            if d_non_cached_in == 0 && d_cached == 0 && d_out == 0 {
                continue;
            }

            let timestamp = obj
                .timestamp
                .0
                .unwrap_or_else(|| *cached_mtime.get_or_insert_with(|| file_mtime_utc(path)));
            let date = date_cache.date_naive(timestamp);

            let (norm_model, raw_model) = split_model_names(&cur_model);
            out.push(UsageEvent {
                session_id: session_id.clone(),
                source: "Codex CLI".to_string(),
                model: norm_model,
                raw_model,
                project: cur_project.clone(),
                timestamp,
                date,
                input_tokens: d_non_cached_in,
                cache_write_tokens: 0,
                cache_read_tokens: d_cached,
                output_tokens: d_out,
                dedup_id: None,
            });
        }
    }
}

/// Normalize raw input tokens across OpenAI-style (input includes cached) vs Anthropic-style (input excludes cached).
pub(super) fn normalize_non_cached_input(
    raw_in: u64,
    cache_read: u64,
    cache_write: u64,
    output: u64,
    reported_total: u64,
) -> u64 {
    if reported_total > 0
        && raw_in
            .saturating_add(cache_read)
            .saturating_add(cache_write)
            .saturating_add(output)
            > reported_total
    {
        raw_in.saturating_sub(cache_read.saturating_add(cache_write))
    } else {
        raw_in
    }
}

/// Strip opaque local proxy/account prefixes (e.g. `mwbt8q...:auto/glm-5.4` -> `glm-5.4`,
/// `custom-local:newapi-5wjw/gemini-3.8-flash-high` -> `gemini-3.8-flash-high`).
pub(super) fn normalize_model_name(raw: &str) -> String {
    let mut s = raw.trim();
    if s.is_empty() {
        return "unknown".to_string();
    }
    if let Some((_, after_slash)) = s.rsplit_once('/') {
        if !after_slash.is_empty() {
            s = after_slash;
        }
    }
    if let Some((prefix, after_colon)) = s.split_once(':') {
        // Keep Ollama tag suffixes like `qwen2.5:14b`, strip long provider IDs like `mwbt8q...:model`
        let looks_like_size_tag = after_colon
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
            || matches!(after_colon, "latest" | "free" | "thinking");
        if !looks_like_size_tag && !after_colon.is_empty() && prefix.len() >= 4 {
            s = after_colon;
        }
    }
    s.trim().to_string()
}

pub(super) fn find_sqlite3_bin() -> Option<&'static str> {
    [
        "/usr/bin/sqlite3",
        "/opt/homebrew/opt/sqlite/bin/sqlite3",
        "/usr/local/bin/sqlite3",
    ]
    .into_iter()
    .find(|&cand| Path::new(cand).is_file())
}

pub(super) fn find_zstd_bin() -> Option<&'static str> {
    ["/opt/homebrew/bin/zstd", "/usr/local/bin/zstd", "/usr/bin/zstd"]
        .into_iter()
        .find(|&cand| Path::new(cand).is_file())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SqliteFlags {
    pub(super) noinit: bool,
    pub(super) safe: bool,
    pub(super) nofollow: bool,
    pub(super) batch: bool,
}

fn run_bounded_command(
    cmd: &mut Command,
    stdin: Stdio,
    timeout: Duration,
    max_bytes: usize,
    include_stderr: bool,
    require_success: bool,
) -> Option<Vec<u8>> {
    cmd.stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(if include_stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let stderr = if include_stderr {
        child.stderr.take()
    } else {
        None
    };
    let exceeded = Arc::new(AtomicBool::new(false));
    let spawn_pipe_reader = |pipe: Box<dyn Read + Send>, flag: Arc<AtomicBool>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut limited = pipe.take((max_bytes as u64).saturating_add(1));
            let _ = limited.read_to_end(&mut buf);
            if buf.len() > max_bytes {
                flag.store(true, Ordering::Relaxed);
            }
            buf
        })
    };
    let out_handle = spawn_pipe_reader(Box::new(stdout), Arc::clone(&exceeded));
    let err_handle = stderr.map(|s| spawn_pipe_reader(Box::new(s), Arc::clone(&exceeded)));

    let deadline = Instant::now() + timeout;
    let mut poll_ms = 1u64;
    let status = loop {
        let abort = exceeded.load(Ordering::Relaxed);
        let wait_res = if abort { None } else { Some(child.try_wait()) };
        match wait_res {
            Some(Ok(Some(st))) => break Some(st),
            Some(Ok(None)) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(10);
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_handle.join();
                if let Some(eh) = err_handle {
                    let _ = eh.join();
                }
                return None;
            }
        }
    };

    let mut out = out_handle.join().ok()?;
    let err = match err_handle {
        Some(eh) => eh.join().ok()?,
        None => Vec::new(),
    };
    let max_total = if include_stderr {
        max_bytes.saturating_mul(2)
    } else {
        max_bytes
    };
    if exceeded.load(Ordering::Relaxed) || out.len().saturating_add(err.len()) > max_total {
        return None;
    }
    if require_success && !status.is_some_and(|s| s.success()) {
        return None;
    }
    if include_stderr && !err.is_empty() {
        if !out.is_empty() {
            out.push(b'\n');
        }
        out.extend_from_slice(&err);
    }
    Some(out)
}

pub(super) fn sqlite_supported_flags(bin: &str) -> SqliteFlags {
    static CAPS: OnceLock<SqliteFlags> = OnceLock::new();
    *CAPS.get_or_init(|| {
        let mut cmd = Command::new(bin);
        cmd.arg("--help");
        // macOS `/usr/bin/sqlite3 --help` prints option documentation to stderr only.
        let text = run_bounded_command(
            &mut cmd,
            Stdio::null(),
            Duration::from_secs(2),
            64 * 1024,
            true,
            false,
        )
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap_or_default();
        SqliteFlags {
            noinit: text.contains("-noinit"),
            safe: text.contains("-safe"),
            nofollow: text.contains("-nofollow"),
            batch: text.contains("-batch"),
        }
    })
}

fn run_bounded_command_stdout(
    cmd: &mut Command,
    timeout: Duration,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    run_bounded_command(cmd, Stdio::null(), timeout, max_bytes, false, true)
}

fn run_bounded_command_with_stdin(
    cmd: &mut Command,
    stdin: Stdio,
    timeout: Duration,
    max_bytes: usize,
) -> Option<Vec<u8>> {
    run_bounded_command(cmd, stdin, timeout, max_bytes, false, true)
}

pub(crate) fn build_hardened_sqlite_readonly_cmd(
    db_path: &Path,
    sql: &str,
) -> std::result::Result<Command, String> {
    let meta = std::fs::symlink_metadata(db_path)
        .map_err(|_| "SQLite 数据库不存在或不可访问".to_string())?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("拒绝读取符号链接或非常规 SQLite 数据库".into());
    }
    let canon_db = std::fs::canonicalize(db_path)
        .map_err(|_| "无法解析 SQLite 数据库路径".to_string())?;
    let canon_meta = std::fs::symlink_metadata(&canon_db)
        .map_err(|_| "SQLite 数据库不存在或不可访问".to_string())?;
    if canon_meta.file_type().is_symlink() || !canon_meta.file_type().is_file() {
        return Err("拒绝读取符号链接或非常规 SQLite 数据库".into());
    }
    let bin = find_sqlite3_bin().ok_or_else(|| "未找到 sqlite3 可执行文件".to_string())?;
    let flags = sqlite_supported_flags(bin);
    let mut cmd = Command::new(bin);
    if flags.noinit {
        cmd.arg("-noinit");
    } else {
        cmd.args(["-init", "/dev/null"]);
    }
    if flags.safe {
        cmd.arg("-safe");
    }
    if flags.nofollow {
        cmd.arg("-nofollow");
    }
    if flags.batch {
        cmd.arg("-batch");
    }
    cmd.arg("-readonly")
        .arg("-json")
        .arg("-cmd")
        .arg(".timeout 2000")
        .arg("--")
        .arg(&canon_db)
        .arg(sql);
    Ok(cmd)
}

pub(crate) fn run_sqlite_json_checked(db_path: &Path, sql: &str) -> Option<Vec<Value>> {
    let mut cmd = build_hardened_sqlite_readonly_cmd(db_path, sql).ok()?;

    let stdout = run_bounded_command_stdout(&mut cmd, Duration::from_secs(5), MAX_COST_JSON_BYTES)?;
    let text = String::from_utf8_lossy(&stdout);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(Vec::new());
    }
    serde_json::from_str::<Vec<Value>>(trimmed).ok()
}

pub(crate) fn run_sqlite_json(db_path: &Path, sql: &str) -> Vec<Value> {
    run_sqlite_json_checked(db_path, sql).unwrap_or_default()
}

pub(crate) fn parse_optional_timestamp_value_utc(v: Option<&Value>) -> Option<DateTime<Utc>> {
    let val = v?;
    if let Some(s) = val.as_str() {
        if let Some(dt) = parse_timestamp_utc(Some(s)) {
            return Some(dt);
        }
        if let Ok(n) = s.trim().parse::<i64>() {
            if let Some(dt) = epoch_to_utc(n) {
                return Some(dt);
            }
        }
    } else if let Some(n) = val.as_i64() {
        if let Some(dt) = epoch_to_utc(n) {
            return Some(dt);
        }
    } else if let Some(f) = val.as_f64() {
        if f.is_finite() {
            if let Some(dt) = epoch_to_utc(f as i64) {
                return Some(dt);
            }
        }
    }
    None
}

pub(crate) fn parse_any_timestamp_utc(v: Option<&Value>, fallback_path: &Path) -> DateTime<Utc> {
    parse_optional_timestamp_value_utc(v).unwrap_or_else(|| file_mtime_utc(fallback_path))
}

pub(super) fn epoch_to_utc(n: i64) -> Option<DateTime<Utc>> {
    if n >= 1_000_000_000_000 {
        Utc.timestamp_millis_opt(n).single()
    } else if n >= 1_000_000_000 {
        Utc.timestamp_opt(n, 0).single()
    } else {
        None
    }
}

#[derive(Deserialize)]
struct OmpUsageFields {
    #[serde(default)]
    input: LenientU64,
    #[serde(default, rename = "inputTokens")]
    input_tokens: LenientU64,
    #[serde(default, rename = "cacheRead")]
    cache_read: LenientU64,
    #[serde(default, rename = "cacheReadTokens")]
    cache_read_tokens: LenientU64,
    #[serde(default, rename = "cacheWrite")]
    cache_write: LenientU64,
    #[serde(default, rename = "cacheWriteTokens")]
    cache_write_tokens: LenientU64,
    #[serde(default)]
    output: LenientU64,
    #[serde(default, rename = "outputTokens")]
    output_tokens: LenientU64,
    #[serde(default, rename = "totalTokens")]
    total_tokens: LenientU64,
}

#[derive(Deserialize)]
struct OmpMessageFields<'a> {
    #[serde(default, borrow)]
    role: LenientStr<'a>,
    #[serde(default, borrow)]
    model: LenientStr<'a>,
    #[serde(default)]
    timestamp: FlexibleTimestamp,
    #[serde(default)]
    usage: LenientObj<OmpUsageFields>,
}

#[derive(Deserialize)]
struct OmpJsonlLine<'a> {
    #[serde(default, borrow, rename = "type")]
    kind: LenientStr<'a>,
    #[serde(default, borrow)]
    id: LenientStr<'a>,
    #[serde(default, borrow)]
    cwd: LenientStr<'a>,
    #[serde(default, borrow, rename = "modelId")]
    model_id: LenientStr<'a>,
    #[serde(default)]
    timestamp: FlexibleTimestamp,
    #[serde(default, borrow)]
    message: LenientObj<OmpMessageFields<'a>>,
}

pub(super) fn parse_omp_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(file) = open_cost_file_nofollow(path) else {
        return;
    };
    let mut reader = BufReader::with_capacity(128 * 1024, file);
    let file_session_id = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "omp-session".into());
    let mut session_id = file_session_id;
    let mut project = project_name_from_claude_path(path);
    if project == "sessions" || project.is_empty() {
        project = "Pi / Oh-My-Pi".to_string();
    }
    let mut fallback_model_raw = "unknown".to_string();
    let mut cached_mtime: Option<DateTime<Utc>> = None;
    let mut date_cache = LocalDateCache::default();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut raw = Vec::with_capacity(16 * 1024);
    let mut idx = 0usize;

    while let Some(ok_len) = read_bounded_line_bytes(&mut reader, &mut raw, MAX_COST_LINE_BYTES) {
        let cur_idx = idx;
        idx += 1;
        if !ok_len {
            continue;
        }
        if is_ignorable_omp_prefix(&raw) {
            continue;
        }
        // Fast check: for assistant messages, `"usage"` sits near the tail of the line; check tail first.
        let tail_start = raw.len().saturating_sub(1024);
        let maybe_relevant = bytes_contains(&raw[tail_start..], b"\"usage\"")
            || bytes_contains(&raw, b"\"usage\"")
            || bytes_contains(&raw, b"\"cwd\"")
            || bytes_contains(&raw, b"\"modelId\"");
        if !maybe_relevant {
            continue;
        }
        let lossy_buf: String;
        let obj: OmpJsonlLine = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(_) => {
                lossy_buf = String::from_utf8_lossy(&raw).into_owned();
                match serde_json::from_str(&lossy_buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                }
            }
        };
        let typ = obj.kind.as_deref().unwrap_or("");
        if typ == "session" {
            if let Some(id) = obj.id.as_deref() {
                if !id.is_empty() {
                    session_id = id.to_string();
                }
            }
            if let Some(cwd) = obj.cwd.as_deref() {
                if !cwd.is_empty() {
                    project = short_project_name(cwd);
                }
            }
            continue;
        }
        if typ == "model_change" {
            if let Some(m) = obj.model_id.as_deref() {
                if !m.is_empty() {
                    fallback_model_raw = m.to_string();
                }
            }
            continue;
        }
        if typ != "message" {
            continue;
        }
        let Some(msg) = obj.message.0 else {
            continue;
        };
        if msg.role.as_deref() != Some("assistant") {
            continue;
        }
        let Some(usage) = msg.usage.0 else {
            continue;
        };
        let ev_id = obj
            .id
            .0
            .filter(|s| !s.is_empty())
            .map(|s| s.into_owned())
            .unwrap_or_else(|| format!("line-{cur_idx}"));
        if !seen_ids.insert(ev_id) {
            continue;
        }

        let raw_in = usage.input.0.or(usage.input_tokens.0).unwrap_or(0);
        let cache_read = usage.cache_read.0.or(usage.cache_read_tokens.0).unwrap_or(0);
        let cache_write = usage.cache_write.0.or(usage.cache_write_tokens.0).unwrap_or(0);
        let output = usage.output.0.or(usage.output_tokens.0).unwrap_or(0);
        let total = usage.total_tokens.0.unwrap_or(0);
        let input_tokens = normalize_non_cached_input(raw_in, cache_read, cache_write, output, total);
        if input_tokens == 0 && cache_write == 0 && cache_read == 0 && output == 0 {
            continue;
        }

        let model_raw_str = msg
            .model
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&fallback_model_raw);
        let (model, raw_model) = split_model_names(model_raw_str);
        let timestamp = obj
            .timestamp
            .0
            .or(msg.timestamp.0)
            .unwrap_or_else(|| *cached_mtime.get_or_insert_with(|| file_mtime_utc(path)));
        let date = date_cache.date_naive(timestamp);

        out.push(UsageEvent {
            session_id: session_id.clone(),
            source: "Pi / Oh-My-Pi".to_string(),
            model,
            raw_model,
            project: project.clone(),
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

pub(super) fn parse_alma_sqlite(db_path: &Path, out: &mut Vec<UsageEvent>) -> bool {
    let queries = [
        "SELECT u.thread_id AS sid, u.model AS model, u.input_tokens AS inp, u.output_tokens AS outp, \
         COALESCE(u.cached_input_tokens, 0) AS cr, COALESCE(u.cache_write_input_tokens, 0) AS cw, \
         COALESCE(u.total_tokens, 0) AS tot, COALESCE(u.timestamp, u.created_at) AS ts, \
         COALESCE(NULLIF(w.name, ''), NULLIF(t.title, ''), 'Alma') AS project \
         FROM usage_records u \
         LEFT JOIN chat_threads t ON u.thread_id = t.id \
         LEFT JOIN workspaces w ON t.workspace_id = w.id",
        "SELECT COALESCE(u.thread_id, 'alma-aux') AS sid, u.model AS model, u.input_tokens AS inp, u.output_tokens AS outp, \
         COALESCE(u.cached_input_tokens, 0) AS cr, COALESCE(u.cache_write_input_tokens, 0) AS cw, \
         COALESCE(u.total_tokens, 0) AS tot, COALESCE(u.timestamp, u.created_at) AS ts, \
         COALESCE(NULLIF(w.name, ''), NULLIF(t.title, ''), 'Alma') AS project \
         FROM aux_usage_records u \
         LEFT JOIN chat_threads t ON u.thread_id = t.id \
         LEFT JOIN workspaces w ON t.workspace_id = w.id",
    ];

    let mut any_query_succeeded = false;
    for sql in queries {
        let Some(rows) = run_sqlite_json_checked(db_path, sql) else {
            continue;
        };
        any_query_succeeded = true;
        for row in rows {
            let raw_in = row.get("inp").and_then(|v| v.as_u64()).unwrap_or(0);
            let output = row.get("outp").and_then(|v| v.as_u64()).unwrap_or(0);
            let cache_read = row.get("cr").and_then(|v| v.as_u64()).unwrap_or(0);
            let cache_write = row.get("cw").and_then(|v| v.as_u64()).unwrap_or(0);
            let total = row.get("tot").and_then(|v| v.as_u64()).unwrap_or(0);
            let input_tokens =
                normalize_non_cached_input(raw_in, cache_read, cache_write, output, total);
            if input_tokens == 0 && cache_write == 0 && cache_read == 0 && output == 0 {
                continue;
            }
            let (model, raw_model) = row
                .get("model")
                .and_then(|v| v.as_str())
                .map(split_model_names)
                .unwrap_or_else(|| ("unknown".into(), None));
            let sid = row
                .get("sid")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("alma-session")
                .to_string();
            let project = row
                .get("project")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(short_project_name)
                .unwrap_or_else(|| "Alma".into());
            let timestamp = parse_any_timestamp_utc(row.get("ts"), db_path);
            let date = timestamp.with_timezone(&Local).date_naive();

            out.push(UsageEvent {
                session_id: sid,
                source: "Alma".to_string(),
                model,
                raw_model,
                project,
                timestamp,
                date,
                input_tokens,
                cache_write_tokens: cache_write,
                cache_read_tokens: cache_read,
                output_tokens: output,
                dedup_id: None,
            });
        }
    }
    any_query_succeeded
}

pub(super) fn is_dsh_session_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    name.ends_with(".jsonl.zstd") || (name.starts_with("session") && name.ends_with(".jsonl"))
}

pub(super) fn parse_dsh_session(path: &Path, source_label: &str, out: &mut Vec<UsageEvent>) {
    let content = if path.extension().and_then(|s| s.to_str()) == Some("zstd") {
        let Some(file) = open_cost_file_nofollow(path) else {
            return;
        };
        let Some(zstd_bin) = find_zstd_bin() else {
            return;
        };
        let mut cmd = Command::new(zstd_bin);
        cmd.arg("-dc");
        let Some(bytes) = run_bounded_command_with_stdin(
            &mut cmd,
            Stdio::from(file),
            Duration::from_secs(5),
            MAX_COST_JSON_BYTES,
        ) else {
            return;
        };
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        match read_cost_file_capped_nofollow(path, MAX_COST_JSON_BYTES) {
            Some(s) => s,
            None => return,
        }
    };

    let mut session_id = path
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "dsh-session".into());
    let mut project = source_label.to_string();
    let mut cur_model_raw = "deepseek-flash".to_string();

    for line in content.lines() {
        if !line.contains("\"session\"")
            && !line.contains("\"request/header\"")
            && !line.contains("\"model/selection\"")
            && !line.contains("\"assistant/message\"")
        {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let typ = obj.get("type").and_then(|v| v.as_str()).unwrap_or("");
        match typ {
            "session" => {
                if let Some(id) = obj.get("id").and_then(|v| v.as_str()) {
                    if !id.is_empty() {
                        session_id = id.to_string();
                    }
                }
                if let Some(cwd) = obj.get("cwd").and_then(|v| v.as_str()) {
                    if !cwd.is_empty() {
                        project = short_project_name(cwd);
                    }
                }
            }
            "request/header" => {
                if let Some(m) = obj
                    .get("data")
                    .and_then(|d| d.get("header"))
                    .and_then(|h| h.get("config"))
                    .and_then(|c| c.get("model"))
                    .and_then(|v| v.as_str())
                {
                    if !m.is_empty() {
                        cur_model_raw = m.to_string();
                    }
                }
            }
            "model/selection" => {
                if let Some(m) = obj
                    .get("data")
                    .and_then(|d| d.get("model"))
                    .and_then(|v| v.as_str())
                {
                    if !m.is_empty() {
                        cur_model_raw = m.to_string();
                    }
                }
            }
            "assistant/message" => {
                let Some(usage) = obj
                    .get("data")
                    .and_then(|d| d.get("usage"))
                    .and_then(|u| u.as_object())
                else {
                    continue;
                };
                let raw_in = usage.get("inputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
                let output = usage.get("outputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
                let cache_read = usage.get("cacheReadTokens").and_then(|v| v.as_u64()).unwrap_or(0);
                let cache_write = usage
                    .get("cacheWriteTokens")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let total = usage.get("totalTokens").and_then(|v| v.as_u64()).unwrap_or(0);
                let input_tokens =
                    normalize_non_cached_input(raw_in, cache_read, cache_write, output, total);
                if input_tokens == 0 && cache_write == 0 && cache_read == 0 && output == 0 {
                    continue;
                }
                let timestamp = parse_any_timestamp_utc(obj.get("time"), path);
                let date = timestamp.with_timezone(&Local).date_naive();
                let (model, raw_model) = split_model_names(&cur_model_raw);

                out.push(UsageEvent {
                    session_id: session_id.clone(),
                    source: source_label.to_string(),
                    model,
                    raw_model,
                    project: project.clone(),
                    timestamp,
                    date,
                    input_tokens,
                    cache_write_tokens: cache_write,
                    cache_read_tokens: cache_read,
                    output_tokens: output,
                    dedup_id: None,
                });
            }
            _ => {}
        }
    }
}

pub(super) fn parse_zcode_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(file) = open_cost_file_nofollow(path) else {
        return;
    };
    let mut reader = BufReader::new(file);
    let fallback_sid = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "zcode-session".into());
    let mut line = String::new();

    while let Some(ok_len) = read_bounded_line(&mut reader, &mut line, MAX_COST_LINE_BYTES) {
        if !ok_len || !line.contains("\"usage\"") {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(usage) = obj
            .get("response")
            .and_then(|r| r.get("usage"))
            .and_then(|u| u.as_object())
        else {
            continue;
        };
        let raw_in = usage.get("inputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = usage.get("outputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = usage.get("cacheReadTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_write = usage.get("cacheWriteTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let total = usage.get("totalTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let input_tokens = normalize_non_cached_input(raw_in, cache_read, cache_write, output, total);
        if input_tokens == 0 && cache_write == 0 && cache_read == 0 && output == 0 {
            continue;
        }
        let (model, raw_model) = obj
            .get("model")
            .and_then(|m| m.get("modelId").or(Some(m)))
            .and_then(|v| v.as_str())
            .or_else(|| obj.get("response").and_then(|r| r.get("modelId")).and_then(|v| v.as_str()))
            .map(split_model_names)
            .unwrap_or_else(|| ("unknown".into(), None));
        let session_id = obj
            .get("sessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| fallback_sid.clone());
        let timestamp = parse_any_timestamp_utc(
            obj.get("completedAt").or_else(|| obj.get("startedAt")),
            path,
        );
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id,
            source: "ZCode".to_string(),
            model,
            raw_model,
            project: "ZCode".to_string(),
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: cache_write,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

pub(super) fn parse_workbuddy_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(file) = open_cost_file_nofollow(path) else {
        return;
    };
    let mut reader = BufReader::new(file);
    let fallback_sid = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "workbuddy-session".into());
    let mut project = "WorkBuddy AI".to_string();
    let mut line = String::new();

    while let Some(ok_len) = read_bounded_line(&mut reader, &mut line, MAX_COST_LINE_BYTES) {
        if !ok_len || (!line.contains("\"assistant\"") && !line.contains("\"cwd\"")) {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(cwd) = obj.get("cwd").and_then(|v| v.as_str()) {
            if !cwd.is_empty() {
                project = short_project_name(cwd);
            }
        }
        if obj.get("role").and_then(|v| v.as_str()) != Some("assistant") {
            continue;
        }
        let Some(pd) = obj.get("providerData").and_then(|v| v.as_object()) else {
            continue;
        };
        let Some(usage) = pd.get("usage").and_then(|v| v.as_object()) else {
            continue;
        };
        let raw_in = usage.get("inputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = usage.get("outputTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let total = usage.get("totalTokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = usage
            .get("inputTokensDetails")
            .and_then(|v| v.as_array())
            .and_then(|arr| arr.first())
            .and_then(|d| d.get("cached_tokens"))
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let input_tokens = normalize_non_cached_input(raw_in, cache_read, 0, output, total);
        if input_tokens == 0 && cache_read == 0 && output == 0 {
            continue;
        }
        let (model, raw_model) = pd
            .get("requestModelId")
            .or_else(|| pd.get("model"))
            .and_then(|v| v.as_str())
            .map(split_model_names)
            .unwrap_or_else(|| ("unknown".into(), None));
        let session_id = obj
            .get("sessionId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .unwrap_or_else(|| fallback_sid.clone());
        let timestamp = parse_any_timestamp_utc(obj.get("timestamp"), path);
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id,
            source: "WorkBuddy AI".to_string(),
            model,
            raw_model,
            project: project.clone(),
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: 0,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

pub(super) fn parse_openmausbot_jsonl(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(file) = open_cost_file_nofollow(path) else {
        return;
    };
    let mut reader = BufReader::new(file);
    let mut line = String::new();

    while let Some(ok_len) = read_bounded_line(&mut reader, &mut line, MAX_COST_LINE_BYTES) {
        if !ok_len {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let raw_in = obj.get("input").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = obj.get("output").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = obj.get("cachedInput").and_then(|v| v.as_u64()).unwrap_or(0);
        let input_tokens = raw_in.saturating_sub(cache_read);
        if input_tokens == 0 && cache_read == 0 && output == 0 {
            continue;
        }
        let (model, raw_model) = obj
            .get("model")
            .and_then(|v| v.as_str())
            .map(split_model_names)
            .unwrap_or_else(|| ("unknown".into(), None));
        let session_id = obj
            .get("threadId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("openmausbot")
            .to_string();
        let project = obj
            .get("botName")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("OpenMausBot")
            .to_string();
        let timestamp = parse_any_timestamp_utc(
            obj.get("endedAt").or_else(|| obj.get("startedAt")),
            path,
        );
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id,
            source: "OpenMausBot".to_string(),
            model,
            raw_model,
            project,
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: 0,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

pub(super) fn parse_opencode_sqlite(db_path: &Path, out: &mut Vec<UsageEvent>) -> bool {
    let Some(tables) = run_sqlite_json_checked(
        db_path,
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('session_v2','session','session_message','message')",
    ) else {
        return false;
    };
    let table_names: HashSet<&str> = tables
        .iter()
        .filter_map(|r| r.get("name").and_then(|v| v.as_str()))
        .collect();
    if !table_names.contains("session_v2") {
        if !table_names.contains("message") {
            return true;
        }
        let legacy_sql = if table_names.contains("session") {
            "SELECT m.id, m.session_id, m.time_created, m.time_updated, m.data, s.directory \
             FROM message m LEFT JOIN session s ON s.id = m.session_id \
             WHERE (CASE WHEN json_valid(m.data) THEN json_extract(m.data, '$.role') END) = 'assistant'"
        } else {
            "SELECT m.id, m.session_id, m.time_created, m.time_updated, m.data, NULL AS directory \
             FROM message m WHERE (CASE WHEN json_valid(m.data) THEN json_extract(m.data, '$.role') END) = 'assistant'"
        };
        let Some(rows) = run_sqlite_json_checked(db_path, legacy_sql) else {
            return false;
        };
        for row in rows {
            let Some(data_str) = row.get("data").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(obj) = serde_json::from_str::<Value>(data_str) else {
                continue;
            };
            let Some(tokens) = obj.get("tokens").and_then(|v| v.as_object()) else {
                continue;
            };
            let input_tokens = tokens.get("input").and_then(|v| v.as_u64()).unwrap_or(0);
            let output = tokens.get("output").and_then(|v| v.as_u64()).unwrap_or(0);
            let cache = tokens.get("cache").and_then(|v| v.as_object());
            let cache_read = cache
                .and_then(|c| c.get("read"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let cache_write = cache
                .and_then(|c| c.get("write"))
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            if input_tokens == 0 && output == 0 && cache_read == 0 && cache_write == 0 {
                continue;
            }
            let (model, raw_model) = obj
                .get("modelID")
                .or_else(|| obj.get("model"))
                .and_then(|v| v.as_str())
                .map(split_model_names)
                .unwrap_or_else(|| ("unknown".into(), None));
            let session_id = row
                .get("session_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| obj.get("sessionID").and_then(|v| v.as_str()))
                .unwrap_or("opencode-session")
                .to_string();
            let project = row
                .get("directory")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    obj.get("path")
                        .and_then(|p| p.get("cwd").or_else(|| p.get("root")))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                })
                .map(short_project_name)
                .unwrap_or_else(|| "OpenCode".into());
            let ts_val = obj
                .get("time")
                .and_then(|t| t.get("completed").or_else(|| t.get("created")))
                .or_else(|| row.get("time_updated"))
                .or_else(|| row.get("time_created"));
            let timestamp = parse_any_timestamp_utc(ts_val, db_path);
            let date = timestamp.with_timezone(&Local).date_naive();
            let dedup_id = row
                .get("id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| format!("opencode:{s}"));
            out.push(UsageEvent {
                session_id,
                source: "OpenCode".to_string(),
                model,
                raw_model,
                project,
                timestamp,
                date,
                input_tokens,
                cache_write_tokens: cache_write,
                cache_read_tokens: cache_read,
                output_tokens: output,
                dedup_id,
            });
        }
        return true;
    }
    let msg_count_expr = if table_names.contains("session_message") {
        "COALESCE((SELECT COUNT(*) FROM session_message m WHERE m.session_id = s.id AND m.type = 'assistant'), 1)"
    } else if table_names.contains("message") {
        "COALESCE((SELECT COUNT(*) FROM message m WHERE m.session_id = s.id AND (CASE WHEN json_valid(m.data) THEN json_extract(m.data, '$.role') END) = 'assistant'), 1)"
    } else {
        "1"
    };
    let sql = format!(
        "SELECT s.id, s.directory, s.model, s.tokens_input, s.tokens_output, s.tokens_cache_read, \
         s.tokens_cache_write, s.time_updated, s.time_created, {msg_count_expr} AS msg_turns \
         FROM session_v2 s \
         WHERE (COALESCE(s.tokens_input,0) + COALESCE(s.tokens_output,0) + \
                COALESCE(s.tokens_cache_read,0) + COALESCE(s.tokens_cache_write,0)) > 0"
    );
    let Some(rows) = run_sqlite_json_checked(db_path, &sql) else {
        return false;
    };
    for row in rows {
        let input_tokens = row.get("tokens_input").and_then(|v| v.as_u64()).unwrap_or(0);
        let output = row.get("tokens_output").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_read = row.get("tokens_cache_read").and_then(|v| v.as_u64()).unwrap_or(0);
        let cache_write = row.get("tokens_cache_write").and_then(|v| v.as_u64()).unwrap_or(0);
        if input_tokens == 0 && output == 0 && cache_read == 0 && cache_write == 0 {
            continue;
        }
        let msg_turns = row
            .get("msg_turns")
            .and_then(|v| v.as_u64())
            .unwrap_or(1)
            .clamp(1, 200);
        let model_raw = row
            .get("model")
            .and_then(|v| v.as_str())
            .and_then(|s| serde_json::from_str::<Value>(s).ok())
            .and_then(|v| v.get("id").and_then(|x| x.as_str()).map(|x| x.to_string()))
            .or_else(|| row.get("model").and_then(|v| v.as_str()).map(|x| x.to_string()))
            .unwrap_or_else(|| "unknown".into());
        let project = row
            .get("directory")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(short_project_name)
            .unwrap_or_else(|| "OpenCode".into());
        let session_id = row
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("opencode-session")
            .to_string();
        let ts_end = parse_any_timestamp_utc(
            row.get("time_updated").or_else(|| row.get("time_created")),
            db_path,
        );
        let ts_start = row
            .get("time_created")
            .map(|v| parse_any_timestamp_utc(Some(v), db_path))
            .filter(|t| *t <= ts_end)
            .unwrap_or(ts_end);
        let span_secs = ts_end.signed_duration_since(ts_start).num_seconds().max(0);
        let (model, raw_model) = split_model_names(&model_raw);

        let per_in = input_tokens / msg_turns;
        let rem_in = input_tokens % msg_turns;
        let per_cw = cache_write / msg_turns;
        let rem_cw = cache_write % msg_turns;
        let per_cr = cache_read / msg_turns;
        let rem_cr = cache_read % msg_turns;
        let per_out = output / msg_turns;
        let rem_out = output % msg_turns;
        for i in 0..msg_turns {
            let last = i + 1 == msg_turns;
            let turn_ts = if msg_turns <= 1 || last {
                ts_end
            } else if span_secs > 0 {
                let offset = (span_secs * i as i64) / (msg_turns as i64 - 1);
                ts_start + chrono::Duration::seconds(offset)
            } else {
                ts_end - chrono::Duration::seconds((msg_turns - 1 - i) as i64 * 15)
            };
            let date = turn_ts.with_timezone(&Local).date_naive();
            out.push(UsageEvent {
                session_id: session_id.clone(),
                source: "OpenCode".to_string(),
                model: model.clone(),
                raw_model: raw_model.clone(),
                project: project.clone(),
                timestamp: turn_ts,
                date,
                input_tokens: per_in + if last { rem_in } else { 0 },
                cache_write_tokens: per_cw + if last { rem_cw } else { 0 },
                cache_read_tokens: per_cr + if last { rem_cr } else { 0 },
                output_tokens: per_out.saturating_add(if last { rem_out } else { 0 }),
                dedup_id: None,
            });
        }
    }
    true
}

pub(super) fn parse_opencode_legacy_json(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(txt) = read_cost_file_capped_nofollow(path, MAX_COST_JSON_BYTES) else {
        return;
    };
    let Ok(obj) = serde_json::from_str::<Value>(&txt) else {
        return;
    };
    if obj.get("role").and_then(|v| v.as_str()) != Some("assistant") {
        return;
    }
    let Some(tokens) = obj.get("tokens").and_then(|v| v.as_object()) else {
        return;
    };
    let input_tokens = tokens.get("input").and_then(|v| v.as_u64()).unwrap_or(0);
    let output = tokens.get("output").and_then(|v| v.as_u64()).unwrap_or(0);
    let cache = tokens.get("cache").and_then(|v| v.as_object());
    let cache_read = cache
        .and_then(|c| c.get("read"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_write = cache
        .and_then(|c| c.get("write"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    if input_tokens == 0 && output == 0 && cache_read == 0 && cache_write == 0 {
        return;
    }
    let (model, raw_model) = obj
        .get("modelID")
        .or_else(|| obj.get("model"))
        .and_then(|v| v.as_str())
        .map(split_model_names)
        .unwrap_or_else(|| ("unknown".into(), None));
    let session_id = obj
        .get("sessionID")
        .and_then(|v| v.as_str())
        .unwrap_or("opencode-legacy")
        .to_string();
    let project = obj
        .get("path")
        .and_then(|p| p.get("cwd").or_else(|| p.get("root")))
        .and_then(|v| v.as_str())
        .map(short_project_name)
        .unwrap_or_else(|| "OpenCode".into());
    let ts_val = obj
        .get("time")
        .and_then(|t| t.get("completed").or_else(|| t.get("created")));
    let timestamp = parse_any_timestamp_utc(ts_val, path);
    let date = timestamp.with_timezone(&Local).date_naive();

    out.push(UsageEvent {
        session_id,
        source: "OpenCode".to_string(),
        model,
        raw_model,
        project,
        timestamp,
        date,
        input_tokens,
        cache_write_tokens: cache_write,
        cache_read_tokens: cache_read,
        output_tokens: output,
        dedup_id: None,
    });
}

#[derive(Deserialize)]
pub(super) struct GeminiTokens {
    #[serde(default)]
    input: LenientU64,
    #[serde(default)]
    cached: LenientU64,
    #[serde(default)]
    output: LenientU64,
    #[serde(default)]
    thoughts: LenientU64,
}

#[derive(Deserialize)]
pub(super) struct GeminiMessage<'a> {
    #[serde(default, borrow, rename = "type")]
    kind: LenientStr<'a>,
    #[serde(default, borrow)]
    model: LenientStr<'a>,
    #[serde(default)]
    timestamp: FlexibleTimestamp,
    #[serde(default, rename = "tokens")]
    token_counts: LenientObj<GeminiTokens>,
}

pub(super) struct LenientVec<T>(pub(super) Vec<T>);

impl<T> Default for LenientVec<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for LenientVec<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
            type Value = LenientVec<T>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("optional json array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(item) = seq.next_element::<LenientObj<T>>()? {
                    if let Some(v) = item.0 {
                        out.push(v);
                    }
                }
                Ok(LenientVec(out))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(LenientVec(Vec::new()))
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(LenientVec(Vec::new()))
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(LenientVec(Vec::new()))
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(LenientVec(Vec::new()))
            }
            fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                Ok(LenientVec(Vec::new()))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(LenientVec(Vec::new()))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(LenientVec(Vec::new()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(LenientVec(Vec::new()))
            }
        }
        deserializer.deserialize_any(V(std::marker::PhantomData))
    }
}

#[derive(Deserialize)]
pub(super) struct GeminiSessionFile<'a> {
    #[serde(default, borrow, rename = "sessionId")]
    session_id: LenientStr<'a>,
    #[serde(default, borrow, rename = "projectHash")]
    project_hash: LenientStr<'a>,
    #[serde(default, borrow)]
    messages: LenientVec<GeminiMessage<'a>>,
}

pub(super) fn parse_gemini_cli_json(path: &Path, out: &mut Vec<UsageEvent>) {
    let Some(txt) = read_cost_file_capped_nofollow(path, MAX_COST_JSON_BYTES) else {
        return;
    };
    let Ok(obj) = serde_json::from_str::<GeminiSessionFile>(&txt) else {
        return;
    };
    let messages = obj.messages.0;
    if messages.is_empty() {
        return;
    }
    let session_id = obj
        .session_id
        .0
        .filter(|s| !s.is_empty())
        .map(|s| s.into_owned())
        .unwrap_or_else(|| {
            path.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "gemini-session".into())
        });
    let project = obj
        .project_hash
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| {
            let prefix: String = s.chars().take(8).collect();
            format!("gemini-{prefix}")
        })
        .unwrap_or_else(|| "Gemini CLI".into());

    for msg in messages {
        if msg.kind.as_deref() != Some("gemini") {
            continue;
        }
        let Some(tokens) = msg.token_counts.0 else {
            continue;
        };
        let raw_in = tokens.input.0.unwrap_or(0);
        let cache_read = tokens.cached.0.unwrap_or(0);
        let output = tokens
            .output
            .0
            .unwrap_or(0)
            .saturating_add(tokens.thoughts.0.unwrap_or(0));
        let input_tokens = raw_in.saturating_sub(cache_read);
        if input_tokens == 0 && cache_read == 0 && output == 0 {
            continue;
        }
        let (model, raw_model) = msg
            .model
            .as_deref()
            .map(split_model_names)
            .unwrap_or_else(|| ("gemini-2.5-pro".into(), None));
        let timestamp = msg.timestamp.0.unwrap_or_else(|| file_mtime_utc(path));
        let date = timestamp.with_timezone(&Local).date_naive();

        out.push(UsageEvent {
            session_id: session_id.clone(),
            source: "Gemini CLI".to_string(),
            model,
            raw_model,
            project: project.clone(),
            timestamp,
            date,
            input_tokens,
            cache_write_tokens: 0,
            cache_read_tokens: cache_read,
            output_tokens: output,
            dedup_id: None,
        });
    }
}

