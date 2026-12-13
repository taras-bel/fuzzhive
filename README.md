# FuzzHive

A multi-vector web HTTP fuzzer written in Rust: payload-based injection checks
across query parameters, form bodies, headers and cookies, with context-aware
detection and JSON/HTML reporting.

> **Authorized testing only.** Use this tool exclusively against systems you own
> or have explicit written permission to test. Unauthorized scanning and
> exploitation are illegal in most jurisdictions. You are responsible for your
> actions.

## Features

- **Injection points**: URL marker (`[INJECT]`), query parameters, POST body,
  headers, cookies, or a raw HTTP request template (`--custom`, `^`/`[INJECT]`
  markers in the request line, headers and body).
- **Techniques**: SQLi (error-based, boolean-based, time-based, UNION-based),
  XSS (context-aware), command injection, LFI (plain and encoding wrappers),
  SSRF (callback listener, cloud metadata, `file://`, internal port scan),
  SSTI, open redirect, CRLF header injection, LDAP and XPath injection.
- **Offline JWT analysis**: `alg=none`, weak HS256 secret, expiry checks.
- **Recon extras**: directory disclosure, credential brute force, race-condition
  burst, slowloris (HTTP and HTTPS).
- **WAF handling**: `--waf-detect` fingerprints common WAFs (Cloudflare,
  ModSecurity, AWS WAF, Akamai, Imperva, Sucuri, FortiWeb, F5, Barracuda) and
  applies a default tamper when one is detected; manual tampers:
  `randomcase`, `urlencode`, `double_urlencode`, `sqlcomment`, `space2comment`,
  `xsshex`, `encode64`, `apostrophe2nullencode`, `rand_comment`.
- **Session handling**: cookie jar in memory plus `--cookie-jar` file loading
  (Netscape or `name=value; ...`), anti-CSRF token refresh (`--csrf-regex`,
  `--token-name`, `--token-url`).
- **Evasion/routing**: proxy rotation (`--proxy-rand` for random per request),
  User-Agent rotation (built-in list, file, random, or a single `--user-agent`).
- **Transport**: custom CA (`--ca-certificate`), TLS version pinning
  (`--ssl-version 6` = TLS 1.2, `7` = TLS 1.3), JSON headers (`--json-headers`).
- **Reporting**: colored console output, JSON and HTML reports, saved response
  bodies, findings log, status-code filter, custom match strings and
  `--find-regex-list` regexes.
- **Tuning**: workers, per-request delay, timeout, retries, probe limit,
  verbose mode.

## False-positive-aware detection

Reflecting endpoints (e.g. `httpbin`) repeat your payload back verbatim, which
naively looks like a vulnerability. fuzzhive reduces this noise:

- XSS context claims are gated on the response `Content-Type`: a JSON echo is
  not treated as an executable HTML context.
- Command-injection, SSRF-metadata and UNION markers are checked only after
  subtracting the echoed request (raw, URL-encoded, form-encoded and
  HTML-escaped forms; normalized for mixed encodings).

Verified live: against `httpbin.org` the tool reports 0 findings, while
intentionally vulnerable public test ranges still report their reflected XSS,
attribute-context XSS and open redirects.

## Build

Requires a Rust toolchain (edition 2021).

```bash
cargo build --release
```

Outputs `target/release/fuzzhive`.

On Windows PowerShell:

```powershell
.\build.ps1
```

### Cross-platform builds

The code is platform-agnostic: TLS is rustls everywhere and there is no
native-tls dependency. Android needs the NDK and its clang wrapper:

```bash
export CC_aarch64_linux_android=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android21-clang
export AR_aarch64_linux_android=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar
cargo build --target aarch64-linux-android
```

iOS: `cargo build --target aarch64-apple-ios` on macOS with Xcode installed.

## Usage

```bash
# Reflected XSS and SQLi on a query parameter
fuzzhive --url "https://target.example/search?q=[INJECT]" --tech xss,sqli

# POST form injection
fuzzhive --url "https://target.example/login" --method POST \
     --data "user=admin&pass=[INJECT]" --tech sqli --time-sqli

# SSRF with a local callback listener
fuzzhive --url "https://target.example/fetch?url=[INJECT]" --tech ssrf \
     --callback http://127.0.0.1:18110 --listen-callback

# WAF-aware scan with reports
fuzzhive --url "https://target.example/?id=[INJECT]" --waf-detect \
     --json-out report.json --html-out report.html

# Offline JWT analysis
fuzzhive --url "https://target.example" --jwt "eyJhbGciOiJIUzI1NiJ9..."
```

Run `fuzzhive --help` for the full option list.

### Raw HTTP request template

`--custom` replays a raw request; every `^` (or `[INJECT]`) is a fuzzing point:

```http
POST /login HTTP/1.1
Host: target.example
Cookie: session=^
Content-Type: application/x-www-form-urlencoded

user=admin&pass=^
```

```bash
fuzzhive --custom request.txt --tech xss,sqli
```

An absolute request target wins; otherwise `--url` (if given) supplies the
scheme and host, falling back to the `Host` header.

### Feature coverage checklist

| Capability | Status |
|---|---|
| URL marker / query / POST / cookie / header injection | done |
| Payload lists from file + extra payloads | done (`--file`, `--payload`) |
| Raw HTTP request template | done (`--custom`) |
| Response string list / regex list | done (`--match`, `--find-regex-list`) |
| Cookie jar file | done (`--cookie-jar`) |
| Anti-CSRF token (name, regex, separate URL) | done (`--token-name`, `--csrf-regex`, `--token-url`) |
| Proxy (single / list / random per request) | done (`--proxy`, `--proxy-list`, `--proxy-rand`) |
| Custom User-Agent / random / list | done (`--user-agent`, `--random-agent`, `--useragent-list`) |
| Tamper set | done + extended (9 tampers) |
| JSON headers | done (`--json-headers`) |
| Custom CA / TLS version | done (`--ca-certificate`, `--ssl-version`) |
| Threads, timeout, log, save response | done (`--workers`, `--timeout`, `--log`, `--save-response`) |
| Brute force / directory disclosure | done (`--brute`, `--dir`) |

## Roadmap

- Mobile UI for Android and iOS (basic interface): Tauri v2 mobile shell
  with a SolidJS UI over the shared Rust core. Scans run in an Android
  foreground service; iOS uses burst scans because of background limits.

## Limitations

- `--ssl-version` 4/5 (TLS 1.0/1.1) are floored to TLS 1.2: rustls does not
  implement the older protocol versions.
- Proxy selection (`--proxy-rand`) is unit-tested; live rotation needs real
  proxy endpoints.
- LDAP/XPath detection has no public test endpoint; it was verified locally
  during development.
- Platform support: Windows is verified end to end; Linux (Docker) and macOS
  (x86_64 and aarch64) were checked with the test suite and `cargo check`;
  Android (aarch64, NDK) with `cargo check`. iOS builds need Apple's
  SDK/Xcode, so they are checked by CI on a macOS runner.

## Tests

```bash
cargo test --release --lib
```

CI runs the unit tests on Windows, Linux and macOS and checks the iOS target.

## Project layout

```
src/main.rs          CLI, scan orchestration, probe execution
src/engine.rs        HTTP engine, injection points, client pool, cookie jar
src/detect.rs        detection signatures, XSS context analysis, echo filtering
src/config.rs        payload sets, tampers, technique selection
src/report.rs        JSON/HTML report writers
src/jwt.rs           offline JWT analysis
mobile/              Tauri v2 + SolidJS mobile shell (Android/iOS)
build.ps1            build + copy binary helper
```

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
