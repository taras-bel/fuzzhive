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

#[derive(Clone, Serialize)]
pub struct FindingEvent {
    pub tech: String,
    pub point: String,
    pub evidence: String,
    pub payload: String,
    pub status: u16,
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

fn emit_finding(app: &AppHandle, tech: &str, point: &str, evidence: String, payload: &str, status: u16) {
    let _ = app.emit(
        "finding",
        FindingEvent {
            tech: tech.to_string(),
            point: point.to_string(),
            evidence,
            payload: payload.to_string(),
            status,
        },
    );
}

async fn waf_probe(app: &AppHandle, clients: &engine::Clients, opts: &Options) -> Option<String> {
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
        let _ = app.emit("scan-status", format!("WAF detected: {} ({} blocked)", vendor, verdict.blocked_probes));
        Some(vendor)
    } else {
        let _ = app.emit("scan-status", "WAF not detected".to_string());
        None
    }
}

async fn run_scan(app: AppHandle, cfg: ScanConfig, cancel: Arc<AtomicBool>) -> Result<(), String> {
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
        let _ = app.emit("scan-status", "WAF detection...".to_string());
        if waf_probe(&app, &clients, &opts).await.is_some() && cfg.tamper.is_empty() {
            opts.tamper = Some("randomcase".to_string());
            let _ = app.emit("scan-status", "WAF found: auto-applied 'randomcase' tamper".to_string());
        }
    }

    let tamper = opts.tamper.clone().unwrap_or_default();
    let mut probes = 0usize;
    for point in &points {
        for tech in &cfg.techniques {
            let Some(list) = payloads.get(tech) else { continue };
            for p in list {
                if cancel.load(Ordering::SeqCst) {
                    let _ = app.emit("scan-status", "cancelled".to_string());
                    return Ok(());
                }
                let rendered = p
                    .replace("{MARKER}", &marker)
                    .replace("{CALLBACK}", "http://127.0.0.1:1");
                let payload = config::apply_tamper(&tamper, &rendered);
                if let Ok(r) = engine::send(&clients, &opts, point, &payload, None).await {
                    probes += 1;
                    if let Some(ev) = detection(tech, &payload, &marker, &r) {
                        emit_finding(&app, tech, &point.describe(), ev, &payload, r.status);
                    }
                }
                let _ = app.emit("scan-status", format!("{} probe(s), {}", probes, point.describe()));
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
                    emit_finding(
                        &app,
                        "sqli",
                        &point.describe(),
                        format!("boolean-based difference (true={} false={})", t.len, f.len),
                        "' AND '1'='1 / ' AND '1'='2",
                        t.status,
                    );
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
                            emit_finding(
                                &app,
                                "sqli",
                                &point.describe(),
                                format!("time-based ({}) {} ms vs {} ms baseline", dbms, r.elapsed_ms, base),
                                payload,
                                r.status,
                            );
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
                        emit_finding(
                            &app,
                            "sqli",
                            &point.describe(),
                            format!("union-based ({}-column query)", cols),
                            &payload,
                            r.status,
                        );
                        break;
                    }
                }
            }
        }
    }

    let _ = app.emit("scan-status", format!("done: {} probe(s)", probes));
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
    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        let res = run_scan(app2.clone(), cfg, cancel).await;
        running.store(false, Ordering::SeqCst);
        let _ = app2.emit("scan-finished", res.err().unwrap_or_default());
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
