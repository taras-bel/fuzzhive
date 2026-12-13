//! FuzzHive mobile shell: Tauri commands over the shared `fuzzhive` core.

use fuzzhive::engine::{self, Options};
use fuzzhive::{config, detect};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanConfig {
    pub url: String,
    pub techniques: Vec<String>,
    pub workers: usize,
    pub timeout: u64,
    pub time_sqli: bool,
    pub tamper: String,
    pub waf_detect: bool,
}

#[derive(Clone, Serialize, Debug)]
pub struct FindingEvent {
    pub tech: String,
    pub point: String,
    pub evidence: String,
    pub payload: String,
    pub status: u16,
}

/// Everything the scan reports, independent of Tauri so the pipeline is
/// testable without an AppHandle.
pub enum ScanEvent {
    Finding(FindingEvent),
    Status(String),
}

#[derive(Default)]
pub struct ScanState {
    running: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
}

fn build_options(cfg: &ScanConfig) -> Options {
    Options {
        url: cfg.url.clone(),
        method: "GET".into(),
        data: None,
        headers: Vec::new(),
        cookie: None,
        inject_headers: Vec::new(),
        workers: cfg.workers.max(1),
        delay_ms: 0,
        timeout_s: cfg.timeout.max(1),
        proxies: Vec::new(),
        random_agent: false,
        useragent_list: Vec::new(),
        csrf_regex: None,
        retries: 1,
        tamper: Some(cfg.tamper.clone()),
        json_headers: false,
        user_agent: Some(format!("FuzzHive-Mobile/{}", env!("CARGO_PKG_VERSION"))),
        ca_certificate: None,
        ssl_version: None,
        proxy_random: false,
        token_url: None,
        template_marker: false,
    }
}

fn next_marker(seed: &mut u64) -> String {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    format!("fuzzhivemark{:x}", *seed & 0xFFFF_FFFF)
}

/// One detection decision, mirroring the CLI's technique arms.
fn detection(tech: &str, payload: &str, marker: &str, resp: &engine::RespInfo) -> Option<String> {
    let clean = detect::strip_reflections(&resp.body, payload);
    let clean_norm = detect::strip_reflections_norm(&resp.body, payload);
    match tech {
        "xss" => detect::xss_context(&resp.headers, &resp.body, payload)
            .map(|c| format!("payload reflected in {} context", c)),
        "sqli" => detect::find_sql_error(&clean).map(|s| format!("SQL error signature: {}", s)),
        "cmdi" => {
            if detect::marker_executed(&resp.body, payload, marker) {
                Some(format!("command marker echoed: {}", marker))
            } else {
                None
            }
        }
        "lfi" => detect::find_lfi_marker(&clean)
            .map(|m| format!("file content marker: {}", m))
            .or_else(|| detect::lfi_encoded_marker(&clean).map(|m| format!("base64-encoded file content: {}", m))),
        "ssrf" => detect::metadata_signature(&clean_norm)
            .map(|s| format!("internal metadata disclosed: {}", s))
            .or_else(|| detect::find_lfi_marker(&clean_norm).map(|m| format!("internal file disclosed: {}", m))),
        "ssti" => detect::ssti_eval(&clean, payload).map(|v| format!("template evaluated to {}", v)),
        "ldap" => detect::find_ldap_error(&clean).map(|s| format!("LDAP error signature: {}", s)),
        "xpath" => detect::find_xpath_error(&clean).map(|s| format!("XPath error signature: {}", s)),
        _ => None,
    }
}

async fn waf_probe<F: Fn(ScanEvent)>(emit: &F, clients: &engine::Clients, opts: &Options) -> Option<String> {
    let benign = engine::send_url(clients, opts, &opts.url).await.ok()?;
    let probes_def: [(&str, &str); 4] = [
        ("id", "1' OR '1'='1' --"),
        ("q", "<script>alert(1)</script>"),
        ("file", "../../../../etc/passwd"),
        ("cmd", ";cat /etc/passwd"),
    ];
    let mut probes = Vec::new();
    for (name, value) in probes_def {
        let v = config::pct_encode(value);
        let base = opts.url.split('#').next().unwrap_or(&opts.url);
        let probe_url = if base.contains("[INJECT]") {
            base.replace("[INJECT]", &v)
        } else if base.contains('?') {
            format!("{}&{}={}", base, name, v)
        } else {
            format!("{}?{}={}", base, name, v)
        };
        if let Ok(r) = engine::send_url(clients, opts, &probe_url).await {
            probes.push(r);
        }
    }
    let verdict = detect::analyze_waf(&benign, &probes);
    if verdict.detected {
        let vendor = verdict.vendor.unwrap_or_else(|| "generic WAF".to_string());
        emit(ScanEvent::Status(format!("WAF detected: {} ({} blocked)", vendor, verdict.blocked_probes)));
        Some(vendor)
    } else {
        emit(ScanEvent::Status("WAF not detected".to_string()));
        None
    }
}

async fn run_scan<F: Fn(ScanEvent)>(cfg: ScanConfig, cancel: Arc<AtomicBool>, emit: F) -> Result<(), String> {
    let mut opts = build_options(&cfg);
    let clients = engine::Clients::build(&opts).map_err(|e| e.to_string())?;
    let points = engine::injection_points(&opts);
    let payloads = config::builtin_payloads();

    let mut seed: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let marker = next_marker(&mut seed);

    if cfg.waf_detect {
        emit(ScanEvent::Status("WAF detection...".to_string()));
        if waf_probe(&emit, &clients, &opts).await.is_some() && cfg.tamper.is_empty() {
            opts.tamper = Some("randomcase".to_string());
            emit(ScanEvent::Status("WAF found: auto-applied 'randomcase' tamper".to_string()));
        }
    }

    let tamper = opts.tamper.clone().unwrap_or_default();
    let mut probes = 0usize;
    for point in &points {
        for tech in &cfg.techniques {
            let Some(list) = payloads.get(tech) else { continue };
            for p in list {
                if cancel.load(Ordering::SeqCst) {
                    emit(ScanEvent::Status("cancelled".to_string()));
                    return Ok(());
                }
                let rendered = p
                    .replace("{MARKER}", &marker)
                    .replace("{CALLBACK}", "http://127.0.0.1:1");
                let payload = config::apply_tamper(&tamper, &rendered);
                if let Ok(r) = engine::send(&clients, &opts, point, &payload, None).await {
                    probes += 1;
                    if let Some(ev) = detection(tech, &payload, &marker, &r) {
                        emit(ScanEvent::Finding(FindingEvent {
                            tech: tech.clone(),
                            point: point.describe(),
                            evidence: ev,
                            payload: payload.clone(),
                            status: r.status,
                        }));
                    }
                }
                emit(ScanEvent::Status(format!("{} probe(s), {}", probes, point.describe())));
            }
        }
    }

    if cfg.techniques.iter().any(|t| t == "sqli") {
        for point in &points {
            if cancel.load(Ordering::SeqCst) {
                break;
            }
            let t = engine::send(&clients, &opts, point, "' AND '1'='1", None).await;
            let f = engine::send(&clients, &opts, point, "' AND '1'='2", None).await;
            if let (Ok(t), Ok(f)) = (t, f) {
                if detect::boolean_diff(t.len, f.len, t.status, f.status, 10) {
                    emit(ScanEvent::Finding(FindingEvent {
                        tech: "sqli".to_string(),
                        point: point.describe(),
                        evidence: format!("boolean-based difference (true={} false={})", t.len, f.len),
                        payload: "' AND '1'='1 / ' AND '1'='2".to_string(),
                        status: t.status,
                    }));
                }
            }
            if cfg.time_sqli {
                let base = engine::send(&clients, &opts, point, "1", None)
                    .await
                    .map(|r| r.elapsed_ms)
                    .unwrap_or(0);
                for (dbms, payload, sleep_ms) in config::TIME_SQLI {
                    if cancel.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(r) = engine::send(&clients, &opts, point, payload, None).await {
                        if detect::time_delay(base, r.elapsed_ms, *sleep_ms as u128) {
                            emit(ScanEvent::Finding(FindingEvent {
                                tech: "sqli".to_string(),
                                point: point.describe(),
                                evidence: format!("time-based ({}) {} ms vs {} ms baseline", dbms, r.elapsed_ms, base),
                                payload: payload.to_string(),
                                status: r.status,
                            }));
                            break;
                        }
                    }
                }
            }
            let umarker = next_marker(&mut seed);
            for (cols, payload) in config::union_payloads(&umarker, 5) {
                if cancel.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(r) = engine::send(&clients, &opts, point, &payload, None).await {
                    if detect::strip_reflections_norm(&r.body, &payload).contains(&umarker) {
                        emit(ScanEvent::Finding(FindingEvent {
                            tech: "sqli".to_string(),
                            point: point.describe(),
                            evidence: format!("union-based ({}-column query)", cols),
                            payload: payload.clone(),
                            status: r.status,
                        }));
                        break;
                    }
                }
            }
        }
    }

    emit(ScanEvent::Status(format!("done: {} probe(s)", probes)));
    Ok(())
}

#[tauri::command]
async fn start_scan(app: AppHandle, state: State<'_, ScanState>, cfg: ScanConfig) -> Result<(), String> {
    if state.running.swap(true, Ordering::SeqCst) {
        return Err("a scan is already running".to_string());
    }
    state.cancel.store(false, Ordering::SeqCst);
    let cancel = state.cancel.clone();
    let running = state.running.clone();
    let events = app.clone();
    let finished = app.clone();
    tauri::async_runtime::spawn(async move {
        let res = run_scan(cfg, cancel, move |ev| match ev {
            ScanEvent::Finding(f) => {
                let _ = events.emit("finding", f);
            }
            ScanEvent::Status(s) => {
                let _ = events.emit("scan-status", s);
            }
        })
        .await;
        running.store(false, Ordering::SeqCst);
        let _ = finished.emit("scan-finished", res.err().unwrap_or_default());
    });
    Ok(())
}

#[tauri::command]
fn stop_scan(state: State<'_, ScanState>) {
    state.cancel.store(true, Ordering::SeqCst);
}

#[tauri::command]
fn export_report(app: AppHandle, json: String) -> Result<String, String> {
    let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("fuzzhive-report-{}.json", ts));
    std::fs::write(&path, json).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let result = tauri::Builder::default()
        .manage(ScanState::default())
        .invoke_handler(tauri::generate_handler![start_scan, stop_scan, export_report])
        .run(tauri::generate_context!());
    if let Err(e) = result {
        eprintln!("fuzzhive-mobile: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn pct_decode(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() {
                if let (Some(h), Some(l)) = ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16)) {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                    continue;
                }
            }
            if b[i] == b'+' {
                out.push(b' ');
            } else {
                out.push(b[i]);
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).to_string()
    }

    /// Minimal reflecting HTTP server: answers every request with
    /// "You searched: <q>" as text/html.
    fn start_reflector() -> (u16, Arc<AtomicBool>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let handle = std::thread::spawn(move || {
            listener.set_nonblocking(true).ok();
            while !stop2.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        let mut buf = [0u8; 2048];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let q = req
                            .split_whitespace()
                            .nth(1)
                            .and_then(|p| p.split_once("q=").map(|(_, v)| pct_decode(v)))
                            .unwrap_or_default();
                        let body = format!("<html><body>You searched: {}</body></html>", q);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                }
            }
        });
        (port, stop, handle)
    }

    #[tokio::test]
    async fn scan_pipeline_finds_reflected_xss() {
        let (port, stop, handle) = start_reflector();
        let cfg = ScanConfig {
            url: format!("http://127.0.0.1:{}/x?q=1", port),
            techniques: vec!["xss".to_string()],
            workers: 1,
            timeout: 5,
            time_sqli: false,
            tamper: String::new(),
            waf_detect: false,
        };
        let findings: Arc<std::sync::Mutex<Vec<FindingEvent>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = findings.clone();
        run_scan(cfg, Arc::new(AtomicBool::new(false)), move |ev| {
            if let ScanEvent::Finding(f) = ev {
                if let Ok(mut v) = sink.lock() {
                    v.push(f);
                }
            }
        })
        .await
        .expect("scan");
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
        let got = findings.lock().map(|v| v.clone()).unwrap_or_default();
        assert!(
            got.iter().any(|f| f.tech == "xss" && f.evidence.contains("html context")),
            "findings: {:?}",
            got.iter().map(|f| (&f.tech, &f.evidence)).collect::<Vec<_>>()
        );
    }
}
