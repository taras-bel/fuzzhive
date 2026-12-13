// detect.rs — response signatures for vulnerability detection.

use crate::engine::RespInfo;

pub const SQL_ERRORS: &[&str] = &[
    "sql syntax",
    "mysql_",
    "mysqli_",
    "ora-0",
    "sqlite",
    "unclosed quotation",
    "odbc",
    "postgresql",
    "syntax error",
    "you have an error in your sql",
    "warning: pg_",
];

pub const LFI_MARKERS: &[&str] = &[
    "root:x:0:0",
    "[extensions]",
    "[fonts]",
    "[mci extensions]",
    "[boot loader]",
];

/// LDAP injection leaves these error strings in the response.
pub const LDAP_ERRORS: &[&str] = &[
    "javax.naming",
    "ldapexception",
    "invalid search filter",
    "ldap_search()",
    "ldap_bind()",
    "invalid dn syntax",
    "protocol error occurred",
];

/// XPath injection leaves these error strings in the response.
pub const XPATH_ERRORS: &[&str] = &[
    "xpathexception",
    "invalid xpath",
    "xpath syntax error",
    "org.jdom",
    "xml.xpath",
    "expression must evaluate",
];

pub fn find_ldap_error(body: &str) -> Option<String> {
    let low = body.to_lowercase();
    LDAP_ERRORS.iter().find(|p| low.contains(**p)).map(|p| p.to_string())
}

pub fn find_xpath_error(body: &str) -> Option<String> {
    let low = body.to_lowercase();
    XPATH_ERRORS.iter().find(|p| low.contains(**p)).map(|p| p.to_string())
}

pub fn find_sql_error(body: &str) -> Option<String> {
    let low = body.to_lowercase();
    SQL_ERRORS.iter().find(|p| low.contains(**p)).map(|p| p.to_string())
}

pub fn find_lfi_marker(body: &str) -> Option<String> {
    LFI_MARKERS
        .iter()
        .find(|p| body.contains(**p) || body.to_lowercase().contains(&p.to_lowercase()))
        .map(|p| p.to_string())
}

/// The payload is reflected verbatim (possible XSS).
pub fn reflected(body: &str, payload: &str) -> bool {
    !payload.is_empty() && body.contains(payload)
}

/// Response `Content-Type`, lowercased, when the server sent one.
pub fn content_type(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_lowercase())
}

/// Whether a browser would parse this response as markup, where a reflected
/// payload can actually execute. A JSON API echoing our payload back is not
/// XSS, however verbatim the reflection is.
pub fn is_html_like(headers: &[(String, String)], body: &str) -> bool {
    match content_type(headers) {
        Some(ct) => {
            ct.contains("text/html")
                || ct.contains("application/xhtml+xml")
                || ct.contains("text/xml")
                || ct.contains("application/xml")
        }
        // No Content-Type: sniff the way a browser would.
        None => {
            let head = body[..body.len().min(1024)].to_lowercase();
            head.contains("<!doctype html") || head.contains("<html") || head.contains("<body")
        }
    }
}

/// Every textual form a server may echo our payload back in: raw,
/// URL-encoded, form-encoded (spaces as '+') and HTML-escaped.
fn reflection_variants(payload: &str) -> Vec<String> {
    let mut v = vec![payload.to_string()];
    let enc = crate::config::pct_encode(payload);
    if enc != payload {
        let plus = enc.replace("%20", "+");
        v.push(enc);
        if !v.contains(&plus) {
            v.push(plus);
        }
    }
    let html = payload
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;");
    if html != payload && !v.contains(&html) {
        v.push(html);
    }
    v
}

/// Body with every echo of `payload` removed. A marker that survives this was
/// produced by the target, not copied from our request — this kills the
/// classic false positive on reflecting endpoints (httpbin and friends),
/// where "command marker echoed" really just means the server repeated us.
pub fn strip_reflections(body: &str, payload: &str) -> String {
    let mut s = body.to_string();
    for v in reflection_variants(payload) {
        s = s.replace(&v, "");
    }
    s
}

fn html_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// Percent-decode `%XX` escapes and turn '+' into a space, so that two
/// encodings of the same echo compare equal.
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' if i + 2 < b.len() => {
                let hi = (b[i + 1] as char).to_digit(16);
                let lo = (b[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b[i]);
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Normalized view for echo comparison: HTML entities unescaped, then
/// percent-encoding decoded.
pub fn normalize_echo(s: &str) -> String {
    pct_decode(&html_unescape(s))
}

/// Like [`strip_reflections`], but in normalized space. Servers rarely echo a
/// payload back byte-identically: a URL echo may keep '|' raw while encoding
/// the spaces as %20, or split `a=&& echo X` into two parameters. After
/// normalizing both sides those echoes still match and get removed.
pub fn strip_reflections_norm(body: &str, payload: &str) -> String {
    let exact = strip_reflections(body, payload);
    let nb = normalize_echo(&exact);
    let np = normalize_echo(payload);
    nb.replace(&np, "")
}

/// Remove `echo <marker>` fragments (any quoting/spacing between the two)
/// from an already echo-stripped body. A shell that executes `echo MARK`
/// prints just `MARK`; an endpoint that echoes our request keeps the word
/// `echo` next to it, even when it splits the payload across parameters.
fn strip_echo_fragments(s: &str, marker: &str) -> String {
    let low = s.to_lowercase();
    let m = marker.to_lowercase();
    let mut out = String::new();
    let mut i = 0usize;
    while let Some(pos) = low[i..].find(&m) {
        let abs = i + pos;
        let before = &low[..abs];
        let trimmed = before.trim_end_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'');
        if trimmed.ends_with("echo") {
            let keep = trimmed.len() - 4;
            out.push_str(&s[i..keep]);
        } else {
            out.push_str(&s[i..abs + marker.len()]);
        }
        i = abs + marker.len();
    }
    out.push_str(&s[i..]);
    out
}

/// Command injection: the marker shows up somewhere the echoed request does
/// not explain it.
pub fn marker_executed(body: &str, payload: &str, marker: &str) -> bool {
    if marker.is_empty() {
        return false;
    }
    let stripped = strip_reflections_norm(body, payload);
    strip_echo_fragments(&stripped, marker).contains(marker)
}

/// A unique marker echoed by the target (command injection).
pub fn marker_present(body: &str, marker: &str) -> bool {
    !marker.is_empty() && body.contains(marker)
}

/// Boolean-based SQL injection: same status, clearly different body length.
pub fn boolean_diff(len_true: usize, len_false: usize, status_true: u16, status_false: u16, threshold: i64) -> bool {
    if status_true != status_false {
        return true;
    }
    ((len_true as i64) - (len_false as i64)).abs() > threshold
}

/// Vendor fingerprints matched against response headers and bodies.
pub const WAF_VENDORS: &[(&str, &[&str])] = &[
    ("Cloudflare", &["cloudflare", "cf-ray", "cf-cache-status", "__cfduid", "cf-chl"]),
    ("ModSecurity", &["mod_security", "modsecurity"]),
    ("AWS WAF", &["aws waf", "awswaf", "x-amzn-waf"]),
    ("Akamai", &["akamai", "akamaighost", "_abck", "x-akamai"]),
    ("Imperva/Incapsula", &["incapsula", "imperva", "visid_incap"]),
    ("Sucuri", &["sucuri"]),
    ("FortiWeb", &["fortiweb", "fortigate"]),
    ("F5 BIG-IP ASM", &["big-ip", "x-wa-info"]),
    ("Barracuda", &["barracuda"]),
];

/// Body phrases that indicate a WAF block page (only counted when absent
/// from the benign baseline body).
pub const WAF_BLOCK_PHRASES: &[&str] = &[
    "request blocked",
    "access denied",
    "blocked by",
    "mod_security",
    "security policy",
    "unusual traffic",
    "bot detection",
    "captcha",
    "403 forbidden",
];

#[derive(Debug, Clone, PartialEq)]
pub struct WafVerdict {
    pub detected: bool,
    pub vendor: Option<String>,
    pub evidence: Vec<String>,
    pub blocked_probes: usize,
    pub total_probes: usize,
}

fn fingerprint(resp: &RespInfo) -> Option<(String, String)> {
    let mut combined = String::new();
    for (k, v) in &resp.headers {
        combined.push_str(&k.to_ascii_lowercase());
        combined.push('=');
        combined.push_str(&v.to_ascii_lowercase());
        combined.push('\n');
    }
    combined.push_str(&resp.body.to_lowercase());
    for (vendor, needles) in WAF_VENDORS {
        for n in *needles {
            if combined.contains(n) {
                return Some((vendor.to_string(), n.to_string()));
            }
        }
    }
    None
}

/// Judge attack probes against the benign baseline: a probe is blocked when
/// it earns an error status the baseline did not, or its body carries a
/// block phrase the baseline body lacks.
pub fn analyze_waf(benign: &RespInfo, probes: &[RespInfo]) -> WafVerdict {
    let benign_low = benign.body.to_lowercase();
    let mut evidence: Vec<String> = Vec::new();
    let mut vendor: Option<String> = None;
    let mut blocked = 0usize;

    let mut all: Vec<&RespInfo> = vec![benign];
    all.extend(probes.iter());
    for r in &all {
        if let Some((v, needle)) = fingerprint(r) {
            if vendor.is_none() {
                vendor = Some(v.clone());
            }
            let ev = format!("{} signature '{}'", v, needle);
            if !evidence.contains(&ev) {
                evidence.push(ev);
            }
        }
    }

    for (i, p) in probes.iter().enumerate() {
        let low = p.body.to_lowercase();
        let phrase = WAF_BLOCK_PHRASES.iter().find(|ph| low.contains(**ph) && !benign_low.contains(**ph));
        let status_blocked = p.status >= 400 && benign.status < 400;
        if status_blocked || phrase.is_some() {
            blocked += 1;
            let why = match phrase {
                Some(ph) => format!("probe {}: block phrase '{}' (HTTP {})", i + 1, ph, p.status),
                None => format!("probe {}: HTTP {} vs benign HTTP {}", i + 1, p.status, benign.status),
            };
            evidence.push(why);
        }
    }

    WafVerdict {
        detected: blocked > 0 || vendor.is_some(),
        vendor,
        evidence,
        blocked_probes: blocked,
        total_probes: probes.len(),
    }
}

/// Classify where `payload` was reflected: executable HTML text, inside a
/// tag/attribute, a URL attribute, or a script block. Context decides whether
/// a verbatim reflection is actually exploitable; the Content-Type decides
/// whether the browser will parse the body as markup at all.
pub fn xss_context(headers: &[(String, String)], body: &str, payload: &str) -> Option<&'static str> {
    if !is_html_like(headers, body) {
        return None;
    }
    let idx = body.find(payload)?;
    let before = &body[..idx];
    let script_open = before.rfind("<script").map(|i| i as isize).unwrap_or(-1);
    let script_close = before.rfind("</script").map(|i| i as isize).unwrap_or(-1);
    if script_open > script_close {
        return Some("script");
    }
    let lt = before.rfind('<').map(|i| i as isize).unwrap_or(-1);
    let gt = before.rfind('>').map(|i| i as isize).unwrap_or(-1);
    if lt > gt {
        let tag = &before[lt as usize..];
        if tag.contains("href=") || tag.contains("src=") || tag.contains("action=") {
            return Some("url-attribute");
        }
        if tag.contains('=') {
            return Some("attribute");
        }
        return Some("tag");
    }
    Some("html")
}

/// Extract `A*B` from a template payload and return the expected product.
pub fn ssti_expected(payload: &str) -> Option<String> {
    let cleaned: String = payload
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '*' || *c == ' ')
        .collect();
    let mut it = cleaned.split('*');
    let a: i64 = it.next()?.trim().parse().ok()?;
    let b: i64 = it.next()?.trim().parse().ok()?;
    Some((a * b).to_string())
}

/// SSTI hit: the arithmetic result appears while the template itself does not
/// (a server that evaluates `{{7331*7}}` returns `51317`, not the template).
pub fn ssti_eval(body: &str, payload: &str) -> Option<String> {
    let expected = ssti_expected(payload)?;
    if body.contains(&expected) && !body.contains(payload) {
        Some(expected)
    } else {
        None
    }
}

/// Open redirect: a Location header pointing at the canary host.
pub fn redirect_target(headers: &[(String, String)], host: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.clone())
        .filter(|v| v.contains(host))
}

/// CRLF injection: the injected header (or its marker) showed up in the
/// response headers.
pub fn crlf_injected(headers: &[(String, String)], marker: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, v)| k.to_lowercase().contains("fuzzhive-injected") || v.contains(marker))
        .map(|(k, v)| format!("{}: {}", k, v))
}

fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &c in s.as_bytes() {
        if c == b'=' {
            break;
        }
        let v = b64_value(c)?;
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// LFI through an encoding wrapper (php://filter): find the longest base64
/// blob, decode it and look for a known file marker inside.
pub fn lfi_encoded_marker(body: &str) -> Option<String> {
    let bytes = body.as_bytes();
    let mut best = "";
    let mut start = 0usize;
    let mut run = 0usize;
    for i in 0..=bytes.len() {
        let is_b64 = i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'+' || bytes[i] == b'/' || bytes[i] == b'=');
        if is_b64 {
            if run == 0 {
                start = i;
            }
            run += 1;
        } else {
            if run >= 40 && run > best.len() {
                best = &body[start..start + run];
            }
            run = 0;
        }
    }
    let decoded = b64_decode(best)?;
    let text = String::from_utf8_lossy(&decoded);
    find_lfi_marker(&text).or_else(|| text.contains("<?php").then(|| "<?php".to_string()))
}

/// Cloud metadata signatures disclosed through SSRF.
pub fn metadata_signature(body: &str) -> Option<&'static str> {
    const META: &[&str] = &[
        "ami-id", "instance-id", "security-credentials", "meta-data", "iam/", "user-data",
    ];
    let low = body.to_lowercase();
    META.iter().find(|m| low.contains(**m)).copied()
}

/// A response slower than the baseline by most of the injected sleep.
pub fn time_delay(baseline_ms: u128, probe_ms: u128, sleep_ms: u128) -> bool {
    probe_ms >= baseline_ms + sleep_ms * 7 / 10
}

#[cfg(test)]
mod extra_tests {
    use super::*;

    fn html() -> Vec<(String, String)> {
        vec![("content-type".to_string(), "text/html; charset=utf-8".to_string())]
    }

    fn json() -> Vec<(String, String)> {
        vec![("content-type".to_string(), "application/json".to_string())]
    }

    #[test]
    fn xss_contexts() {
        assert_eq!(xss_context(&html(), "<p>hi X</p>", "X"), Some("html"));
        assert_eq!(xss_context(&html(), "<input value=\"X\">", "X"), Some("attribute"));
        assert_eq!(xss_context(&html(), "<a href=\"X\">", "X"), Some("url-attribute"));
        assert_eq!(xss_context(&html(), "<script>var a='X'</script>", "X"), Some("script"));
        assert_eq!(xss_context(&html(), "nothing", "X"), None);
    }

    #[test]
    fn xss_content_type_gate() {
        // A JSON API echoing the payload is a reflection, not XSS.
        assert_eq!(xss_context(&json(), "{\"q\": \"<script>alert(1)</script>\"}", "<script>alert(1)</script>"), None);
        // No Content-Type: sniff the body.
        assert_eq!(xss_context(&[], "<html><body>X</body></html>", "X"), Some("html"));
        assert_eq!(xss_context(&[], "plain X", "X"), None);
    }

    #[test]
    fn echo_is_not_execution() {
        let payload = "; echo fuzzhivemarkabc";
        let echoed = format!("{{\"args\": {{\"q\": \"{}\"}}}}", payload);
        assert!(!strip_reflections(&echoed, payload).contains("fuzzhivemarkabc"));
        // Encoded echo must be stripped too.
        let enc = crate::config::pct_encode(payload);
        assert!(!strip_reflections(&format!("q={}", enc), payload).contains("fuzzhivemarkabc"));
        // Real output survives while the echoed request text is removed.
        let executed = format!("output: fuzzhivemarkabc\n(echo of {})", payload);
        assert!(strip_reflections(&executed, payload).contains("fuzzhivemarkabc"));
    }

    #[test]
    fn metadata_echo_is_not_ssrf() {
        let payload = "http://169.254.169.254/latest/meta-data/";
        let echoed = format!("{{\"q\": \"{}\", \"url\": \"{}\"}}", payload, crate::config::pct_encode(payload));
        assert_eq!(metadata_signature(&strip_reflections(&echoed, payload)), None);
        assert_eq!(metadata_signature(&strip_reflections("ami-id: i-123", payload)), Some("ami-id"));
    }

    #[test]
    fn union_echo_is_not_injection() {
        let marker = "fuzzhiveunionabc";
        let payload = "' UNION SELECT 'fuzzhiveunionabc'-- -";
        assert!(!strip_reflections(&format!("q={}", payload), payload).contains(marker));
        assert!(strip_reflections("results: fuzzhiveunionabc", payload).contains(marker));
    }

    #[test]
    fn marker_execution_vs_echo() {
        let marker = "fuzzhivemarkabc";
        // `&&` payload: httpbin splits it into two parameters and keeps a
        // mixed encoding in the url field (raw '&&', encoded spaces).
        let payload = format!("&& echo {}", marker);
        let echoed = format!(
            "{{\"args\": {{\" echo {m}\": \"\", \"q\": \"\"}}, \"url\": \"https://h/get?q=&&%20echo%20{m}\"}}",
            m = marker
        );
        assert!(!marker_executed(&echoed, &payload, marker));
        // `|` payload: raw separator, encoded spaces in the url echo.
        let payload2 = format!("| echo {}", marker);
        let echoed2 = format!(
            "{{\"q\": \"| echo {m}\", \"url\": \"https://h/get?q=|%20echo%20{m}\"}}",
            m = marker
        );
        assert!(!marker_executed(&echoed2, &payload2, marker));
        // Real command output survives.
        assert!(marker_executed(&format!("<pre>{}</pre>", marker), &payload, marker));
        // Executed and echoed: the output still counts.
        assert!(marker_executed(&format!("<pre>{}</pre> q=&& echo {}", marker, marker), &payload, marker));
    }

    #[test]
    fn union_echo_mixed_encoding() {
        let marker = "fuzzhiveunionabc";
        let payload = format!("' UNION SELECT '{}',NULL-- -", marker);
        let echoed = format!(
            "{{\"q\": \"{}\", \"url\": \"https://h/get?q=%27%20UNION%20SELECT%20%27{}%27%2CNULL--%20-\"}}",
            payload, marker
        );
        assert!(!strip_reflections_norm(&echoed, &payload).contains(marker));
        assert!(strip_reflections_norm("results: fuzzhiveunionabc", &payload).contains(marker));
    }

    #[test]
    fn ssti_detection() {
        assert_eq!(ssti_expected("{{7331*7}}"), Some("51317".to_string()));
        assert_eq!(ssti_expected("<%= 7331*7 %>"), Some("51317".to_string()));
        assert!(ssti_eval("result: 51317", "{{7331*7}}").is_some());
        assert!(ssti_eval("echo {{7331*7}}", "{{7331*7}}").is_none());
        assert!(ssti_eval("no math", "{{7331*7}}").is_none());
    }

    #[test]
    fn redirect_and_crlf() {
        let h = vec![("location".to_string(), "https://fuzzhive.example/".to_string())];
        assert!(redirect_target(&h, "fuzzhive.example").is_some());
        assert!(redirect_target(&h, "other.example").is_none());
        let h = vec![("x-fuzzhive-injected".to_string(), "MARK".to_string())];
        assert_eq!(crlf_injected(&h, "MARK").as_deref(), Some("x-fuzzhive-injected: MARK"));
    }

    #[test]
    fn base64_lfi() {
        // 40 'A' are exactly 30 zero bytes, then "[extensions]" follows.
        let enc = format!("{}{}", "A".repeat(40), "W2V4dGVuc2lvbnNd");
        assert!(b64_decode(&enc).unwrap().ends_with(b"[extensions]"));
        assert_eq!(lfi_encoded_marker(&format!("<pre>{}</pre>", enc)), Some("[extensions]".to_string()));
        assert_eq!(lfi_encoded_marker("<pre>plain text</pre>"), None);
    }

    #[test]
    fn metadata_and_timing() {
        assert_eq!(metadata_signature("ami-id: i-123"), Some("ami-id"));
        assert_eq!(metadata_signature("<html>hello</html>"), None);
        assert!(time_delay(20, 3050, 3000));
        assert!(!time_delay(20, 200, 3000));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sql_error_signatures() {
        assert!(find_sql_error("You have an error in your SQL syntax near").is_some());
        assert!(find_sql_error("Warning: mysql_fetch_assoc(): ...").is_some());
        assert!(find_sql_error("all good").is_none());
    }

    #[test]
    fn lfi_signatures() {
        assert_eq!(find_lfi_marker("root:x:0:0:root:/root:/bin/bash").unwrap(), "root:x:0:0");
        assert!(find_lfi_marker("[fonts]\r\n").is_some());
        assert!(find_lfi_marker("nothing here").is_none());
    }

    #[test]
    fn ldap_xpath_signatures() {
        assert!(find_ldap_error("javax.naming.directory.InvalidSearchFilterException").is_some());
        assert!(find_ldap_error("LDAPException: invalid filter").is_some());
        assert!(find_ldap_error("all good").is_none());
        assert!(find_xpath_error("XPathException: invalid expression").is_some());
        assert!(find_xpath_error("org.jdom.JDOMException").is_some());
        assert!(find_xpath_error("all good").is_none());
    }

    #[test]
    fn reflection_and_marker() {
        assert!(reflected("<html>hello world</html>", "hello world"));
        assert!(!reflected("<html>hello</html>", "world"));
        assert!(marker_present("output: MYMARKER done", "MYMARKER"));
        assert!(!marker_present("output", "MYMARKER"));
    }

    fn resp(status: u16, body: &str, headers: &[(&str, &str)]) -> RespInfo {
        RespInfo {
            status,
            len: body.len(),
            body: body.to_string(),
            elapsed_ms: 1,
            headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    #[test]
    fn waf_modsecurity_block_page() {
        let benign = resp(200, "welcome to the shop", &[]);
        let probes = vec![
            resp(403, "ModSecurity: Request blocked by WAF", &[]),
            resp(200, "welcome to the shop", &[]),
        ];
        let v = analyze_waf(&benign, &probes);
        assert!(v.detected);
        assert_eq!(v.vendor.as_deref(), Some("ModSecurity"));
        assert_eq!(v.blocked_probes, 1);
    }

    #[test]
    fn waf_cloudflare_header_fingerprint() {
        let benign = resp(200, "ok", &[("cf-ray", "abc123"), ("server", "cloudflare")]);
        let probes = vec![resp(503, "temporarily unavailable", &[("cf-ray", "def456")])];
        let v = analyze_waf(&benign, &probes);
        assert!(v.detected);
        assert_eq!(v.vendor.as_deref(), Some("Cloudflare"));
        assert_eq!(v.blocked_probes, 1); // 503 vs benign 200
    }

    #[test]
    fn waf_absent_on_clean_site() {
        let benign = resp(200, "<script>reflected</script>", &[]);
        let probes = vec![
            resp(200, "<script>reflected</script>", &[]),
            resp(200, "root:x:0:0 reflected", &[]),
        ];
        let v = analyze_waf(&benign, &probes);
        assert!(!v.detected);
        assert_eq!(v.vendor, None);
        assert_eq!(v.blocked_probes, 0);
    }

    #[test]
    fn boolean_difference() {
        assert!(boolean_diff(1000, 200, 200, 200, 10));
        assert!(!boolean_diff(1000, 995, 200, 200, 10));
        assert!(boolean_diff(100, 100, 200, 500, 10));
    }
}
