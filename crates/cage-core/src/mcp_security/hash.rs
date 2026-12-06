use super::*;

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256 & Base64 Decoder (zero external dependencies)
// ============================================================================

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().enumerate().take(16) {
            let j = i * 4;
            *word = u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{word:08x}");
    }
    out
}

pub(super) fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.len() < 4 {
        return None;
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rem = bytes.len() - i;
        if rem == 1 {
            return None;
        }
        let b0 = b64_val(bytes[i])?;
        let b1 = b64_val(bytes[i + 1])?;
        let b2 = if rem > 2 && bytes[i + 2] != b'=' {
            Some(b64_val(bytes[i + 2])?)
        } else {
            None
        };
        let b3 = if rem > 3 && bytes[i + 3] != b'=' {
            Some(b64_val(bytes[i + 3])?)
        } else {
            None
        };

        out.push((b0 << 2) | (b1 >> 4));
        if let Some(v2) = b2 {
            out.push((b1 << 4) | (v2 >> 2));
            if let Some(v3) = b3 {
                out.push((v2 << 6) | v3);
            }
        }
        i += 4;
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

// ============================================================================
// Canonical JSON & Deterministic Schema Hashing
// ============================================================================

pub fn canonical_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted: BTreeMap<String, Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonical_json(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonical_json).collect()),
        other => other.clone(),
    }
}

pub fn canonical_json_string(val: &Value) -> String {
    let canon = canonical_json(val);
    serde_json::to_string(&canon).unwrap_or_else(|_| "null".to_string())
}

pub fn compute_tool_schema_sha256(name: &str, description: &str, input_schema: &Value) -> String {
    compute_tool_schema_sha256_full(name, None, description, input_schema, None, None)
}

pub fn compute_tool_schema_sha256_full(
    name: &str,
    title: Option<&str>,
    description: &str,
    input_schema: &Value,
    output_schema: Option<&Value>,
    annotations: Option<&Value>,
) -> String {
    compute_tool_schema_sha256_with_extra(
        name,
        title,
        description,
        input_schema,
        output_schema,
        annotations,
        None,
    )
}

pub(crate) fn compute_tool_schema_sha256_with_extra(
    name: &str,
    title: Option<&str>,
    description: &str,
    input_schema: &Value,
    output_schema: Option<&Value>,
    annotations: Option<&Value>,
    extra: Option<&Value>,
) -> String {
    let mut obj = serde_json::Map::new();
    obj.insert("name".into(), Value::String(name.to_string()));
    obj.insert("description".into(), Value::String(description.to_string()));
    obj.insert("inputSchema".into(), canonical_json(input_schema));
    if let Some(t) = title.filter(|s| !s.is_empty()) {
        obj.insert("title".into(), Value::String(t.to_string()));
    }
    if let Some(out) = output_schema.filter(|v| !v.is_null()) {
        obj.insert("outputSchema".into(), canonical_json(out));
    }
    if let Some(ann) = annotations.filter(|v| !v.is_null()) {
        obj.insert("annotations".into(), canonical_json(ann));
    }
    if let Some(ext) = extra.filter(|v| match v {
        Value::Null => false,
        Value::Object(m) => !m.is_empty(),
        _ => true,
    }) {
        obj.insert("extra".into(), canonical_json(ext));
    }
    let payload = canonical_json_string(&Value::Object(obj));
    sha256_hex(payload.as_bytes())
}

pub fn compute_bundle_sha256(tools: &[McpToolInfo]) -> String {
    let mut pairs: Vec<(&str, &str)> = tools
        .iter()
        .map(|t| (t.name.as_str(), t.schema_sha256.as_str()))
        .collect();
    pairs.sort_unstable();
    let arr: Vec<Value> = pairs
        .into_iter()
        .map(|(name, sha)| json!({ "name": name, "schema_sha256": sha }))
        .collect();
    let canon = canonical_json_string(&Value::Array(arr));
    sha256_hex(canon.as_bytes())
}

pub fn compute_bundle_sha256_with_instructions(
    tools: &[McpToolInfo],
    instructions: Option<&str>,
) -> String {
    let Some(inst) = instructions.filter(|s| !s.is_empty()) else {
        return compute_bundle_sha256(tools);
    };
    let mut pairs: Vec<(&str, &str)> = tools
        .iter()
        .map(|t| (t.name.as_str(), t.schema_sha256.as_str()))
        .collect();
    pairs.sort_unstable();
    let arr: Vec<Value> = pairs
        .into_iter()
        .map(|(name, sha)| json!({ "name": name, "schema_sha256": sha }))
        .collect();
    let canon = canonical_json_string(&json!({
        "instructions": inst,
        "tools": arr,
    }));
    sha256_hex(canon.as_bytes())
}

