// jwt.rs — offline JWT analysis: decode, algorithm checks, weak HS256
// secrets and claim expiration. No network access needed.

use serde_json::Value;

/// Secrets that are common in examples and copy-pasted configs.
pub const WEAK_SECRETS: &[&str] = &[
    "secret", "password", "admin", "123456", "changeme", "jwt", "key",
    "supersecret", "secretkey", "fuzzhive",
];

#[derive(Debug, Clone)]
pub struct JwtIssue {
    pub severity: &'static str,
    pub kind: String,
    pub evidence: String,
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d) = (h[0], h[1], h[2], h[3]);
        let (mut e, mut f, mut g, mut hh) = (h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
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

    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&sha256(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Vec::with_capacity(64 + msg.len());
    let mut outer = Vec::with_capacity(64 + 32);
    for b in k.iter() {
        inner.push(b ^ 0x36);
        outer.push(b ^ 0x5c);
    }
    inner.extend_from_slice(msg);
    outer.extend_from_slice(&sha256(&inner));
    sha256(&outer)
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

pub fn b64url_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decoded header and payload as pretty JSON (for display).
pub fn describe(token: &str) -> (String, String) {
    let parts: Vec<&str> = token.trim().split('.').collect();
    let pretty = |p: Option<&&str>| -> String {
        p.and_then(|s| b64url_decode(s))
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .map(|v| serde_json::to_string_pretty(&v).unwrap_or_default())
            .unwrap_or_else(|| "<undecodable>".to_string())
    };
    (pretty(parts.first()), pretty(parts.get(1)))
}

pub fn analyze(token: &str) -> Vec<JwtIssue> {
    let mut issues = Vec::new();
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        issues.push(JwtIssue {
            severity: "info",
            kind: "not a JWT".into(),
            evidence: format!("expected 3 dot-separated parts, got {}", parts.len()),
        });
        return issues;
    }
    let header: Value = b64url_decode(parts[0])
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let payload: Value = b64url_decode(parts[1])
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("").to_string();

    if alg.eq_ignore_ascii_case("none") {
        issues.push(JwtIssue {
            severity: "high",
            kind: "alg=none".into(),
            evidence: "token is unsigned; a server accepting it bypasses verification".into(),
        });
    }
    if alg.eq_ignore_ascii_case("HS256") {
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = b64url_decode(parts[2]).unwrap_or_default();
        for s in WEAK_SECRETS {
            if hmac_sha256(s.as_bytes(), signing_input.as_bytes()).as_slice() == sig.as_slice() {
                issues.push(JwtIssue {
                    severity: "high",
                    kind: "weak HMAC secret".into(),
                    evidence: format!("HS256 signature verifies with secret '{}'", s),
                });
                break;
            }
        }
    }
    match payload.get("exp").and_then(|v| v.as_u64()) {
        Some(exp) if exp < now_secs() => issues.push(JwtIssue {
            severity: "medium",
            kind: "expired token".into(),
            evidence: format!("exp={} is in the past", exp),
        }),
        Some(_) => {}
        None => issues.push(JwtIssue {
            severity: "low",
            kind: "no exp claim".into(),
            evidence: "token never expires".into(),
        }),
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    #[test]
    fn sha256_vectors() {
        assert_eq!(hex(&sha256(b"")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(hex(&sha256(b"abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn hmac_vector() {
        // RFC-style vector: key "key", message "The quick brown fox...".
        assert_eq!(
            hex(&hmac_sha256(b"key", b"The quick brown fox jumps over the lazy dog")),
            "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[test]
    fn base64url_roundtrip() {
        for s in [&b"a"[..], b"ab", b"abc", b"header.payload"] {
            assert_eq!(b64url_decode(&b64url_encode(s)).unwrap(), s);
        }
    }

    fn make(header: &str, payload: &str, secret: Option<&str>) -> String {
        let h = b64url_encode(header.as_bytes());
        let p = b64url_encode(payload.as_bytes());
        match secret {
            Some(s) => {
                let sig = hmac_sha256(s.as_bytes(), format!("{}.{}", h, p).as_bytes());
                format!("{}.{}.{}", h, p, b64url_encode(&sig))
            }
            None => format!("{}.{}", h, p),
        }
    }

    #[test]
    fn detects_none_alg() {
        let t = format!("{}.", make(r#"{"alg":"none","typ":"JWT"}"#, r#"{"sub":"1"}"#, None));
        let kinds: Vec<String> = analyze(&t).iter().map(|i| i.kind.clone()).collect();
        assert!(kinds.contains(&"alg=none".to_string()));
    }

    #[test]
    fn detects_weak_secret() {
        let t = make(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"1","exp":9999999999}"#, Some("secret"));
        let kinds: Vec<String> = analyze(&t).iter().map(|i| i.kind.clone()).collect();
        assert!(kinds.contains(&"weak HMAC secret".to_string()), "{:?}", kinds);
    }

    #[test]
    fn strong_secret_not_flagged() {
        let t = make(r#"{"alg":"HS256","typ":"JWT"}"#, r#"{"sub":"1","exp":9999999999}"#, Some("a-very-long-random-key-42"));
        let kinds: Vec<String> = analyze(&t).iter().map(|i| i.kind.clone()).collect();
        assert!(!kinds.contains(&"weak HMAC secret".to_string()));
    }
}
