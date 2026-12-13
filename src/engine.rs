// engine.rs — HTTP request engine: injection points, client pool (proxies,
// random UA), request sending and anti-CSRF token handling.

use anyhow::{Context, Result};
use regex::Regex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

#[derive(Clone, Debug)]
pub struct Options {
    pub url: String,
    pub method: String,
    pub data: Option<String>,
    pub headers: Vec<(String, String)>,
    pub cookie: Option<String>,
    pub inject_headers: Vec<String>,
    pub workers: usize,
    pub delay_ms: u64,
    pub timeout_s: u64,
    pub proxies: Vec<String>,
    pub random_agent: bool,
    pub useragent_list: Vec<String>,
    pub csrf_regex: Option<String>,
    pub retries: usize,
    pub tamper: Option<String>,
    pub json_headers: bool,
    pub user_agent: Option<String>,
    pub ca_certificate: Option<std::path::PathBuf>,
    pub ssl_version: Option<u32>,
    pub proxy_random: bool,
    pub token_url: Option<String>,
    pub template_marker: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum PointKind {
    Query(String),
    Body(String),
    Header(String),
    Cookie(String),
    Marker,
    /// Raw HTTP request template: the payload replaces every `[INJECT]`
    /// (originally `^`) in the request line, headers and body.
    TemplateMarker,
}

#[derive(Clone, Debug)]
pub struct Point {
    pub kind: PointKind,
}

impl Point {
    pub fn describe(&self) -> String {
        match &self.kind {
            PointKind::Query(n) => format!("query:{}", n),
            PointKind::Body(n) => format!("body:{}", n),
            PointKind::Header(n) => format!("header:{}", n),
            PointKind::Cookie(n) => format!("cookie:{}", n),
            PointKind::Marker => "url-marker".to_string(),
            PointKind::TemplateMarker => "template-marker".to_string(),
        }
    }
}

pub fn injection_points(opts: &Options) -> Vec<Point> {
    if opts.template_marker {
        return vec![Point { kind: PointKind::TemplateMarker }];
    }
    if opts.url.contains("[INJECT]") {
        return vec![Point { kind: PointKind::Marker }];
    }
    let mut pts = Vec::new();
    if let Some((_, q)) = opts.url.split_once('?') {
        for part in q.split('&') {
            if let Some((k, _)) = part.split_once('=') {
                pts.push(Point { kind: PointKind::Query(k.to_string()) });
            }
        }
    }
    if let Some(d) = &opts.data {
        for part in d.split('&') {
            if let Some((k, _)) = part.split_once('=') {
                pts.push(Point { kind: PointKind::Body(k.to_string()) });
            }
        }
    }
    for h in &opts.inject_headers {
        pts.push(Point { kind: PointKind::Header(h.clone()) });
    }
    if let Some(c) = &opts.cookie {
        for part in c.split(';') {
            if let Some((k, _)) = part.trim().split_once('=') {
                pts.push(Point { kind: PointKind::Cookie(k.trim().to_string()) });
            }
        }
    }
    if pts.is_empty() {
        pts.push(Point { kind: PointKind::Marker });
    }
    pts
}

pub fn inject_query(url: &str, name: &str, payload: &str) -> String {
    let (base, query) = match url.split_once('?') {
        Some((b, q)) => (b, q),
        None => return url.to_string(),
    };
    let mut parts = Vec::new();
    for p in query.split('&') {
        if let Some((k, v)) = p.split_once('=') {
            if k == name {
                parts.push(format!("{}={}{}", k, v, payload));
                continue;
            }
        }
        parts.push(p.to_string());
    }
    format!("{}?{}", base, parts.join("&"))
}

pub fn inject_form(data: &str, name: &str, payload: &str) -> String {
    let mut parts = Vec::new();
    for p in data.split('&') {
        if let Some((k, v)) = p.split_once('=') {
            if k == name {
                parts.push(format!("{}={}{}", k, v, payload));
                continue;
            }
        }
        parts.push(p.to_string());
    }
    parts.join("&")
}

pub fn inject_cookie(cookie: &str, name: &str, payload: &str) -> String {
    let mut parts = Vec::new();
    for p in cookie.split(';') {
        let p = p.trim();
        if let Some((k, v)) = p.split_once('=') {
            if k.trim() == name {
                parts.push(format!("{}={}{}", k.trim(), v, payload));
                continue;
            }
        }
        if !p.is_empty() {
            parts.push(p.to_string());
        }
    }
    parts.join("; ")
}

const AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.5 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/118.0",
];

pub struct Clients {
    pub pool: Vec<reqwest::Client>,
    counter: AtomicUsize,
    rng: std::sync::atomic::AtomicU64,
    proxy_random: bool,
    agents: Vec<String>,
    jar: Mutex<HashMap<String, String>>,
}

impl Clients {
    pub fn build(opts: &Options) -> Result<Self> {
        let mut pool = Vec::new();
        if opts.proxies.is_empty() {
            pool.push(Self::client(opts, None)?);
        } else {
            for p in &opts.proxies {
                pool.push(Self::client(opts, Some(p.clone()))?);
            }
        }
        let agents = if opts.useragent_list.is_empty() {
            AGENTS.iter().map(|s| s.to_string()).collect()
        } else {
            opts.useragent_list.clone()
        };
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E3779B97F4A7C15)
            ^ ((std::process::id() as u64) << 32)
            | 1;
        Ok(Self {
            pool,
            counter: AtomicUsize::new(0),
            rng: std::sync::atomic::AtomicU64::new(seed),
            proxy_random: opts.proxy_random,
            agents,
            jar: Mutex::new(HashMap::new()),
        })
    }

    /// Seed the session cookie jar (e.g. from a cookie jar file).
    pub fn load_jar(&self, pairs: Vec<(String, String)>) {
        if let Ok(mut jar) = self.jar.lock() {
            for (k, v) in pairs {
                jar.insert(k, v);
            }
        }
    }

    /// Cookie jar contents as a "k=v; k2=v2" header value.
    pub fn jar_header(&self) -> String {
        match self.jar.lock() {
            Ok(jar) => jar.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join("; "),
            Err(_) => String::new(),
        }
    }

    fn update_jar(&self, resp: &reqwest::Response) {
        if let Ok(mut jar) = self.jar.lock() {
            for sc in resp.headers().get_all("set-cookie") {
                if let Ok(s) = sc.to_str() {
                    let pair = s.split(';').next().unwrap_or(s);
                    if let Some((k, v)) = pair.split_once('=') {
                        jar.insert(k.trim().to_string(), v.trim().to_string());
                    }
                }
            }
        }
    }

    fn client(opts: &Options, proxy: Option<String>) -> Result<reqwest::Client> {
        // Do not follow redirects: a fuzzer must see the raw status and the
        // Location header (open-redirect detection, dir 301/302, brute 302).
        let mut b = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(opts.timeout_s.max(1)));
        if let Some(p) = proxy {
            b = b.proxy(reqwest::Proxy::all(p).context("invalid proxy URL")?);
        }
        if let Some(path) = &opts.ca_certificate {
            let pem = std::fs::read(path)
                .with_context(|| format!("cannot read CA certificate {}", path.display()))?;
            let cert = reqwest::Certificate::from_pem(&pem).context("invalid PEM CA certificate")?;
            b = b.add_root_certificate(cert);
        }
        if let Some(v) = opts.ssl_version {
            use reqwest::tls;
            // The original numbered SSLv1..TLS1.2; rustls only speaks TLS
            // 1.2/1.3, so lower requests are floored and reported as such.
            match v {
                4 | 5 => b = b.min_tls_version(tls::Version::TLS_1_2),
                6 => b = b.min_tls_version(tls::Version::TLS_1_2).max_tls_version(tls::Version::TLS_1_2),
                7 => b = b.min_tls_version(tls::Version::TLS_1_3).max_tls_version(tls::Version::TLS_1_3),
                _ => anyhow::bail!(
                    "--ssl-version {}: rustls supports TLS 1.2 (6) and TLS 1.3 (7) only; SSLv2/SSLv3 are not available",
                    v
                ),
            }
        }
        Ok(b.build()?)
    }

    pub fn next(&self) -> &reqwest::Client {
        let i = next_proxy_index(&self.counter, &self.rng, self.pool.len(), self.proxy_random);
        &self.pool[i]
    }

    pub fn random_agent(&self) -> &str {
        let i = self.counter.load(Ordering::SeqCst) % self.agents.len();
        &self.agents[i]
    }
}

/// Pick a proxy slot: round-robin by default, or a xorshift pseudo-random
/// spread when `--proxy-rand` is set. Kept pure apart from the atomic state
/// so the selection mechanism is unit-testable without network.
fn next_proxy_index(
    counter: &AtomicUsize,
    rng: &std::sync::atomic::AtomicU64,
    len: usize,
    random: bool,
) -> usize {
    if random && len > 1 {
        let mut s = rng.load(Ordering::Relaxed);
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        rng.store(s, Ordering::Relaxed);
        (s as usize) % len
    } else {
        counter.fetch_add(1, Ordering::SeqCst) % len
    }
}

#[derive(Debug, Clone)]
pub struct RespInfo {
    pub status: u16,
    pub len: usize,
    pub body: String,
    pub elapsed_ms: u128,
    pub headers: Vec<(String, String)>,
}

pub async fn fetch_csrf(clients: &Clients, opts: &Options) -> Option<String> {
    let re = Regex::new(opts.csrf_regex.as_deref()?).ok()?;
    let url = opts.token_url.as_deref().unwrap_or(&opts.url);
    let resp = clients.next().get(url).send().await.ok()?;
    let body = resp.text().await.ok()?;
    re.captures(&body)?.get(1).map(|m| m.as_str().to_string())
}

async fn do_request(
    clients: &Clients, opts: &Options, url: &str, data: &str,
    headers: &[(String, String)], cookie: &str, csrf_token: Option<&str>,
) -> Result<RespInfo> {
    // Merge the explicit cookie with the session cookie jar.
    let jar = clients.jar_header();
    let mut cookie_all = cookie.to_string();
    if !jar.is_empty() {
        if !cookie_all.is_empty() {
            cookie_all.push_str("; ");
        }
        cookie_all.push_str(&jar);
    }

    let mut attempt = 0;
    loop {
        attempt += 1;
        let client = clients.next();
        let method = reqwest::Method::from_bytes(opts.method.to_uppercase().as_bytes())?;
        let mut req = client.request(method, url);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        if !cookie_all.is_empty() {
            req = req.header("Cookie", &cookie_all);
        }
        let mut body = data.to_string();
        if let Some(tok) = csrf_token {
            body = body.replace("[CSRF]", tok);
        }
        if !body.is_empty() {
            let content_type = if opts.json_headers {
                "application/json"
            } else {
                "application/x-www-form-urlencoded"
            };
            req = req.header("Content-Type", content_type).body(body);
        }
        if opts.json_headers {
            req = req.header("Accept", "application/json");
        }
        if let Some(ua) = &opts.user_agent {
            req = req.header("User-Agent", ua);
        } else if opts.random_agent {
            req = req.header("User-Agent", clients.random_agent());
        }

        let t0 = std::time::Instant::now();
        match req.send().await {
            Ok(resp) => {
                clients.update_jar(&resp);
                let status = resp.status().as_u16();
                let headers: Vec<(String, String)> = resp
                    .headers()
                    .iter()
                    .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                    .collect();
                let body = resp.text().await.unwrap_or_default();
                return Ok(RespInfo { status, len: body.len(), body, elapsed_ms: t0.elapsed().as_millis(), headers });
            }
            Err(e) => {
                if attempt > opts.retries {
                    return Err(e.into());
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

/// Send a request with `payload` injected at `point`.
pub async fn send(
    clients: &Clients, opts: &Options, point: &Point, payload: &str,
    csrf_token: Option<&str>,
) -> Result<RespInfo> {
    let mut url = opts.url.clone();
    let mut data = opts.data.clone().unwrap_or_default();
    let mut headers = opts.headers.clone();
    let mut cookie = opts.cookie.clone().unwrap_or_default();

    match &point.kind {
        PointKind::Marker => {
            if url.contains("[INJECT]") {
                url = url.replace("[INJECT]", payload);
            } else {
                url = format!("{}{}", url, payload);
            }
        }
        // Encode the payload for URL/form contexts so that separators like
        // '&' or '#' reach the server as part of the value (the server
        // decodes them back).
        PointKind::Query(name) => url = inject_query(&url, name, &crate::config::pct_encode(payload)),
        PointKind::Body(name) => data = inject_form(&data, name, &crate::config::pct_encode(payload)),
        PointKind::Header(name) => {
            if let Some(h) = headers.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
                h.1 = format!("{}{}", h.1, payload);
            } else {
                headers.push((name.clone(), payload.to_string()));
            }
        }
        PointKind::Cookie(name) => cookie = inject_cookie(&cookie, name, payload),
        PointKind::TemplateMarker => {
            url = url.replace("[INJECT]", payload);
            data = data.replace("[INJECT]", payload);
            for h in headers.iter_mut() {
                h.1 = h.1.replace("[INJECT]", payload);
            }
        }
    }

    if opts.delay_ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(opts.delay_ms)).await;
    }
    do_request(clients, opts, &url, &data, &headers, &cookie, csrf_token).await
}

/// Send a plain URL request (no injection) — used for baselines and dir scans.
pub async fn send_url(clients: &Clients, opts: &Options, url: &str) -> Result<RespInfo> {
    do_request(clients, opts, url, "", &opts.headers, &opts.cookie.clone().unwrap_or_default(), None).await
}

/// Send a POST body (used by the credential brute force).
pub async fn send_post(clients: &Clients, opts: &Options, body: &str) -> Result<RespInfo> {
    do_request(clients, opts, &opts.url, body, &opts.headers, &opts.cookie.clone().unwrap_or_default(), None).await
}

/// A raw HTTP request template (`--custom`): request line, headers, body.
#[derive(Debug, Clone, PartialEq)]
pub struct RawRequest {
    pub method: String,
    pub target: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

/// Parse a raw HTTP request. Both the original `^` and our `[INJECT]` mark
/// injection points; they are normalized to `[INJECT]`.
pub fn parse_raw_request(text: &str) -> Result<RawRequest> {
    let normalized = text.replace("\r\n", "\n").replace('^', "[INJECT]");
    let (head, body) = normalized.split_once("\n\n").unwrap_or((normalized.as_str(), ""));
    let mut lines = head.lines();
    let first = lines.next().context("empty HTTP request template")?;
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().context("template request line has no target")?.to_string();
    let mut headers = Vec::new();
    let mut host = None;
    for line in lines {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_string();
            let v = v.trim().to_string();
            if k.eq_ignore_ascii_case("host") {
                host = Some(v.clone());
            }
            headers.push((k, v));
        }
    }
    Ok(RawRequest { method, target, host, headers, body: body.to_string() })
}

/// Resolve a template into a base URL. An absolute request target wins;
/// otherwise `--url`'s scheme+authority (if given) or the Host header with a
/// port-derived scheme is used.
pub fn template_url(req: &RawRequest, base: Option<&str>) -> Result<String> {
    if req.target.starts_with("http://") || req.target.starts_with("https://") {
        return Ok(req.target.clone());
    }
    let path = if req.target.starts_with('/') { req.target.clone() } else { format!("/{}", req.target) };
    if let Some(base) = base {
        let base = base.trim_end_matches('/');
        return Ok(format!("{}{}", base, path));
    }
    let host = req.host.as_deref().context("template has a relative target and no Host header; pass --url")?;
    let scheme = if host.ends_with(":443") { "https" } else { "http" };
    Ok(format!("{}://{}{}", scheme, host, path))
}

/// Parse a cookie jar file: Netscape format (7 tab-separated fields, as
/// exported by browsers and curl) or a plain `name=value; name2=value2`
/// header line. `#HttpOnly_` cookies are kept, other `#` lines skipped.
pub fn parse_cookie_jar(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = if let Some(rest) = line.strip_prefix("#HttpOnly_") {
            rest
        } else if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        } else {
            line
        };
        let fields: Vec<&str> = line.split('\t').collect();
        if fields.len() >= 7 {
            out.push((fields[5].trim().to_string(), fields[6].trim().to_string()));
            continue;
        }
        for part in line.split(';') {
            if let Some((k, v)) = part.trim().split_once('=') {
                out.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(url: &str) -> Options {
        Options {
            url: url.to_string(),
            method: "GET".into(),
            data: None,
            headers: vec![],
            cookie: None,
            inject_headers: vec![],
            workers: 1,
            delay_ms: 0,
            timeout_s: 5,
            proxies: vec![],
            random_agent: false,
            useragent_list: vec![],
            csrf_regex: None,
            retries: 0,
            tamper: None,
            json_headers: false,
            user_agent: None,
            ca_certificate: None,
            ssl_version: None,
            proxy_random: false,
            token_url: None,
            template_marker: false,
        }
    }

    #[test]
    fn query_injection() {
        assert_eq!(inject_query("http://h/a?x=1&q=abc", "q", "PAY"),
                   "http://h/a?x=1&q=abcPAY");
        assert_eq!(inject_query("http://h/a?q=abc", "nope", "PAY"),
                   "http://h/a?q=abc");
    }

    #[test]
    fn form_and_cookie() {
        assert_eq!(inject_form("a=1&b=2", "b", "X"), "a=1&b=2X");
        assert_eq!(inject_cookie("a=1; b=2", "b", "X"), "a=1; b=2X");
    }

    #[test]
    fn points_from_options() {
        let mut o = opts("http://h/p?q=1&r=2");
        o.data = Some("a=1".into());
        o.inject_headers = vec!["X-Test".into()];
        o.cookie = Some("s=1".into());
        let pts = injection_points(&o);
        let names: Vec<String> = pts.iter().map(|p| p.describe()).collect();
        assert!(names.contains(&"query:q".to_string()));
        assert!(names.contains(&"query:r".to_string()));
        assert!(names.contains(&"body:a".to_string()));
        assert!(names.contains(&"header:X-Test".to_string()));
        assert!(names.contains(&"cookie:s".to_string()));
    }

    #[test]
    fn marker_mode() {
        let o = opts("http://h/p/[INJECT]");
        let pts = injection_points(&o);
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0].kind, PointKind::Marker);
    }

    #[test]
    fn raw_request_template() {
        let text = "POST /login?next=^ HTTP/1.1\r\nHost: 127.0.0.1:18111\r\nCookie: a=^; b=2\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=^";
        let r = parse_raw_request(text).unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.target, "/login?next=[INJECT]");
        assert_eq!(r.host.as_deref(), Some("127.0.0.1:18111"));
        assert!(r.headers.iter().any(|(k, v)| k == "Cookie" && v == "a=[INJECT]; b=2"));
        assert_eq!(r.body, "user=admin&pass=[INJECT]");
        assert_eq!(template_url(&r, None).unwrap(), "http://127.0.0.1:18111/login?next=[INJECT]");
        assert_eq!(template_url(&r, Some("https://base.example")).unwrap(), "https://base.example/login?next=[INJECT]");
        let abs = parse_raw_request("GET https://t.example/x?q=[INJECT] HTTP/1.1\nHost: ignored\n\n").unwrap();
        assert_eq!(template_url(&abs, None).unwrap(), "https://t.example/x?q=[INJECT]");
        assert!(parse_raw_request("").is_err());
    }

    #[test]
    fn template_marker_point() {
        let mut o = opts("http://h/p");
        o.template_marker = true;
        let pts = injection_points(&o);
        assert_eq!(pts.len(), 1);
        assert_eq!(pts[0].kind, PointKind::TemplateMarker);
        assert_eq!(pts[0].describe(), "template-marker");
    }

    #[test]
    fn cookie_jar_formats() {
        let netscape = "# Netscape HTTP Cookie File\n.example.test\tTRUE\t/\tFALSE\t0\tsess\tabc123\n#HttpOnly_.example.test\tTRUE\t/\tFALSE\t0\thttpOnly\tzzz\n";
        assert_eq!(
            parse_cookie_jar(netscape),
            vec![("sess".to_string(), "abc123".to_string()), ("httpOnly".to_string(), "zzz".to_string())]
        );
        assert_eq!(
            parse_cookie_jar("auth=letmein; theme=dark"),
            vec![("auth".to_string(), "letmein".to_string()), ("theme".to_string(), "dark".to_string())]
        );
        assert!(parse_cookie_jar("# only a comment\n").is_empty());
    }

    #[test]
    fn proxy_selection_round_robin_and_random() {
        use std::sync::atomic::AtomicU64;
        let c = AtomicUsize::new(0);
        let r = AtomicU64::new(0x1234_5678_9abc_def1);
        let seq: Vec<usize> = (0..6).map(|_| next_proxy_index(&c, &r, 3, false)).collect();
        assert_eq!(seq, vec![0, 1, 2, 0, 1, 2]);
        let c2 = AtomicUsize::new(0);
        let r2 = AtomicU64::new(0x1234_5678_9abc_def1);
        let spread: Vec<usize> = (0..30).map(|_| next_proxy_index(&c2, &r2, 4, true)).collect();
        assert!(spread.iter().all(|i| *i < 4));
        let distinct: std::collections::BTreeSet<usize> = spread.into_iter().collect();
        assert!(distinct.len() > 1);
    }
}
