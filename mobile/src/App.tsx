import { createSignal, For, Show, onMount, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Finding = { tech: string; point: string; evidence: string; payload: string; status: number };

const TECHS = ["sqli", "xss", "cmdi", "lfi", "ssrf", "ssti", "ldap", "xpath"];

export default function App() {
  const [url, setUrl] = createSignal("http://127.0.0.1:18111/xss?q=1");
  const [techs, setTechs] = createSignal<string[]>(["xss"]);
  const [workers, setWorkers] = createSignal(4);
  const [timeout, setTimeout] = createSignal(10);
  const [timeSqli, setTimeSqli] = createSignal(false);
  const [tamper, setTamper] = createSignal("");
  const [wafDetect, setWafDetect] = createSignal(false);
  const [running, setRunning] = createSignal(false);
  const [status, setStatus] = createSignal("idle");
  const [findings, setFindings] = createSignal<Finding[]>([]);
  const [exportPath, setExportPath] = createSignal("");

  let unlisten: (() => void) | undefined;
  onMount(async () => {
    const u1 = await listen<Finding>("finding", (e) => setFindings((f) => [...f, e.payload]));
    const u2 = await listen<string>("scan-status", (e) => setStatus(e.payload));
    const u3 = await listen<string>("scan-finished", (e) => {
      setRunning(false);
      setStatus(e.payload ? "error: " + e.payload : "finished");
    });
    unlisten = () => { u1(); u2(); u3(); };
  });
  onCleanup(() => unlisten?.());

  const toggleTech = (t: string) =>
    setTechs((xs) => (xs.includes(t) ? xs.filter((x) => x !== t) : [...xs, t]));

  async function start() {
    setFindings([]);
    setExportPath("");
    setRunning(true);
    setStatus("starting...");
    try {
      await invoke("start_scan", {
        cfg: {
          url: url(),
          techniques: techs(),
          workers: workers(),
          timeout: timeout(),
          timeSqli: timeSqli(),
          tamper: tamper(),
          wafDetect: wafDetect(),
        },
      });
    } catch (e) {
      setRunning(false);
      setStatus("error: " + String(e));
    }
  }

  async function stop() {
    await invoke("stop_scan");
    setStatus("stopping...");
  }

  async function exportReport() {
    const json = JSON.stringify({ target: url(), findings: findings() }, null, 2);
    const path = await invoke<string>("export_report", { json });
    setExportPath(path);
  }

  return (
    <main>
      <header>
        <h1>FuzzHive</h1>
        <p class="sub">multi-vector web HTTP fuzzer</p>
      </header>

      <section class="card">
        <label>Target URL</label>
        <input
          value={url()}
          onInput={(e) => setUrl(e.currentTarget.value)}
          placeholder="https://target/?id=[INJECT]"
          autocapitalize="off"
          autocorrect="off"
          spellcheck={false}
        />

        <label>Techniques</label>
        <div class="chips">
          <For each={TECHS}>
            {(t) => (
              <button class={techs().includes(t) ? "chip on" : "chip"} onClick={() => toggleTech(t)}>
                {t}
              </button>
            )}
          </For>
        </div>

        <div class="row">
          <label>
            Workers
            <input type="number" min="1" max="64" value={workers()}
              onInput={(e) => setWorkers(+e.currentTarget.value || 1)} />
          </label>
          <label>
            Timeout (s)
            <input type="number" min="1" max="120" value={timeout()}
              onInput={(e) => setTimeout(+e.currentTarget.value || 10)} />
          </label>
        </div>

        <label>
          Tamper
          <select value={tamper()} onChange={(e) => setTamper(e.currentTarget.value)}>
            <option value="">none</option>
            <option>randomcase</option>
            <option>urlencode</option>
            <option>double_urlencode</option>
            <option>sqlcomment</option>
            <option>space2comment</option>
            <option>xsshex</option>
            <option>encode64</option>
            <option>apostrophe2nullencode</option>
            <option>rand_comment</option>
          </select>
        </label>

        <div class="row checks">
          <label>
            <input type="checkbox" checked={timeSqli()}
              onChange={(e) => setTimeSqli(e.currentTarget.checked)} /> time-based SQLi
          </label>
          <label>
            <input type="checkbox" checked={wafDetect()}
              onChange={(e) => setWafDetect(e.currentTarget.checked)} /> WAF detect
          </label>
        </div>

        <div class="row">
          <button class="primary" disabled={running() || !url()} onClick={start}>Start</button>
          <button disabled={!running()} onClick={stop}>Stop</button>
        </div>
        <p class="status">status: {status()}</p>
      </section>

      <section class="card">
        <div class="row between">
          <h2>Findings ({findings().length})</h2>
          <button disabled={findings().length === 0} onClick={exportReport}>Export JSON</button>
        </div>
        <Show when={exportPath()}>
          <p class="path">{exportPath()}</p>
        </Show>
        <Show when={findings().length > 0} fallback={<p class="empty">No findings yet.</p>}>
          <ul class="findings">
            <For each={findings()}>
              {(f) => (
                <li>
                  <span class={"badge " + f.tech}>{f.tech}</span>
                  <span class="evidence">{f.evidence}</span>
                  <code>{f.payload}</code>
                </li>
              )}
            </For>
          </ul>
        </Show>
      </section>

      <footer>Authorized testing only.</footer>
    </main>
  );
}
