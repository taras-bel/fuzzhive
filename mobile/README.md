# FuzzHive mobile

Basic mobile interface for FuzzHive: a [Tauri v2](https://v2.tauri.app) shell
with a [SolidJS](https://www.solidjs.com) UI over the shared Rust core
(`../src/lib.rs`).

## Layout

```
mobile/
  src/                 SolidJS UI (App.tsx, styles.css)
  index.html           Vite entry
  src-tauri/           Tauri v2 Rust backend
    src/lib.rs         commands: start_scan / stop_scan / export_report
    tauri.conf.json
    capabilities/      core:default permission
```

The backend reuses `fuzzhive::engine`, `fuzzhive::config` and
`fuzzhive::detect`: injection-point discovery, payload sets and the same
detection decisions as the CLI. Findings stream to the UI as Tauri events
(`finding`, `scan-status`, `scan-finished`).

## Requirements

- Rust (stable) and Node.js 20+
- Desktop: WebView2 on Windows, WebKitGTK on Linux
- Android: JDK 17+, Android SDK, Android NDK
- iOS: macOS with Xcode

## Develop (desktop window)

```bash
npm install
npm run tauri dev
```

## Android

```bash
export ANDROID_HOME=...        # Android SDK
export NDK_HOME=...           # Android NDK
npm run tauri android init    # once
npm run tauri android build
```

On Windows PowerShell set the same variables with `$env:ANDROID_HOME = ...`.

## iOS

On macOS with Xcode:

```bash
npm run tauri ios init       # once
npm run tauri ios build
```

## Notes

- Scans run while the app is in the foreground. Running them in the
  background needs an Android foreground service and, on iOS, is limited to
  short bursts.
- Use it only against systems you own or are authorized to test.
