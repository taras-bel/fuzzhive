// report.rs — findings, statistics, JSON and HTML reports.

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub tech: String,
    pub point: String,
    pub url: String,
    pub method: String,
    pub payload: String,
    pub evidence: String,
    pub status: u16,
    pub length: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Stats {
    pub probes: usize,
    pub errors: usize,
    pub findings: usize,
    pub dirs: usize,
    pub credentials: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: String,
    pub target: String,
    pub started: u64,
    pub finished: u64,
    pub findings: Vec<Finding>,
    pub stats: Stats,
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl Report {
    pub fn new(target: &str) -> Self {
        Self {
            tool: "fuzzhive".to_string(),
            target: target.to_string(),
            started: now_secs(),
            finished: 0,
            findings: Vec::new(),
            stats: Stats::default(),
        }
    }

    pub fn finish(&mut self) {
        self.finished = now_secs();
        self.stats.findings = self.findings.len();
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".to_string())
    }

    pub fn to_html(&self) -> String {
        fn esc(s: &str) -> String {
            s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
        }
        let mut rows = String::new();
        for f in &self.findings {
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>\n",
                esc(&f.tech), esc(&f.point), esc(&f.url), esc(&f.payload),
                esc(&f.evidence), f.status, f.length
            ));
        }
        format!(
            "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>FuzzHive report</title>\n\
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:24px}}table{{border-collapse:collapse;width:100%}}\
th,td{{border:1px solid #ccc;padding:6px 8px;text-align:left;vertical-align:top}}\
th{{background:#223}}code{{word-break:break-all}}.meta{{color:#555;margin-bottom:12px}}</style></head>\n\
<body><h1>FuzzHive scan report</h1>\n\
<div class=\"meta\">Target: <b>{}</b> &middot; started {} &middot; finished {} &middot; \
probes: {} &middot; errors: {} &middot; findings: {}</div>\n\
<table><tr><th>Tech</th><th>Point</th><th>URL</th><th>Payload</th><th>Evidence</th><th>Status</th><th>Length</th></tr>\n\
{}</table></body></html>\n",
            esc(&self.target), self.started, self.finished,
            self.stats.probes, self.stats.errors, self.findings.len(), rows
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Report {
        let mut r = Report::new("http://t/");
        r.findings.push(Finding {
            tech: "xss".into(),
            point: "query:q".into(),
            url: "http://t/?q=1<script>".into(),
            method: "GET".into(),
            payload: "<script>alert(1)</script>".into(),
            evidence: "reflected".into(),
            status: 200,
            length: 100,
        });
        r.finish();
        r
    }

    #[test]
    fn json_roundtrip() {
        let r = sample();
        let text = r.to_json();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["findings"][0]["tech"], "xss");
        assert_eq!(v["stats"]["findings"], 1);
    }

    #[test]
    fn html_escapes() {
        let r = sample();
        let html = r.to_html();
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("<table>"));
    }
}
