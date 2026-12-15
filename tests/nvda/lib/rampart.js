// CODEMAP FILE: tests/nvda/lib/rampart.js
// Product: Rampart (oli-site-check), read-only public-surface hostname checker
// Role: Starts and stops the real Rampart.exe for one NVDA test, sends keys through NVDA the way a screen-reader user would, and refuses any key press that could leave the app or start a lookup it should not.
// Called by: tests/nvda/test/rampart.nvda.test.js.
// Calls: Guidepup (nvda.press, nvda.type), uia-reader (read-only UI Automation reader: focus, hostname, live settings, results list, and a LiveRegionChanged counter), lib/speech.js.
// Invariants: Stops only the process it started. Never presses Enter. Presses Space only after UI Automation confirms focus is on the control the test named, and never on the email link or Open report. Types a hostname only on CI, only the one mapped to private addresses, and reads the box back before Check is pressed.
// Map: docs/CODEMAP.md
import { spawn, execFile } from "node:child_process";
import { createInterface } from "node:readline";
import { existsSync } from "node:fs";
import guidepup from "@guidepup/guidepup";

const { nvda } = guidepup;
const delay = (ms) => new Promise((r) => setTimeout(r, ms));

/** Controls a test must never activate (by UI Automation id or name), and why. */
const NEVER_ACTIVATE = [
  { match: (f) => f.focusId === "OpenButton", why: "Open report opens a system file dialog" },
  { match: (f) => (f.focusName ?? "").includes("@"), why: "the email link opens the computer's mail program" },
];

/** The read-only UI Automation reader built from tests/nvda/uia-reader. */
function readerPath() {
  const p = process.env.RAMPART_UIA_READER;
  if (!p || !existsSync(p)) {
    throw new Error(`RAMPART_UIA_READER is not set to the built UiaReader.exe (it is '${p ?? ""}'). nvda.yml builds tests/nvda/uia-reader and sets it.`);
  }
  return p;
}

export function exePath() {
  const p = process.env.RAMPART_EXE;
  if (!p || !existsSync(p)) {
    throw new Error(`RAMPART_EXE is not set to a Rampart.exe that exists (it is '${p ?? ""}'). Publish it the way tools/publish.ps1 does, then set RAMPART_EXE. See .github/workflows/nvda.yml.`);
  }
  return p;
}

/**
 * Reads focus, the hostname box, the live settings and the results list through UI Automation. Read only.
 * Fails plainly after 20 seconds, and rejects when the reader reports any read it could not make.
 */
export function readUia(pid) {
  return new Promise((resolve, reject) => {
    execFile(readerPath(), ["read", String(pid)],
      { timeout: 20000, windowsHide: true }, (err, stdout, stderr) => {
        if (err) { reject(new Error(`The UI Automation safety reader failed (${err.message}). ${stderr}`.trim())); return; }
        let r;
        try { r = JSON.parse(stdout.trim()); }
        catch { reject(new Error(`The UI Automation safety reader printed something that is not JSON: '${stdout.trim().slice(0, 200)}'`)); return; }
        if (r.error) { reject(new Error(`The UI Automation safety reader could not read Rampart: ${r.error}. Nothing was pressed.`)); return; }
        resolve(r);
      });
  });
}

export class Rampart {
  /** @param {import("./speech.js").SpeechLog} speech */
  constructor(speech) { this.speech = speech; this.proc = null; }

  /**
   * Starts Rampart.exe and waits until NVDA has announced the hostname box, which has focus at start.
   * Fails with what NVDA said if that does not happen in 90 seconds.
   */
  async start() {
    const m = this.speech.mark();
    this.proc = spawn(exePath(), [], { stdio: "ignore", windowsHide: false });
    this.exited = null;
    this.proc.once("exit", (code) => { this.exited = code ?? "signal"; });
    this.proc.once("error", (e) => { this.exited = `error ${e.message}`; });
    const t0 = Date.now();
    for (;;) {
      if (this.exited !== null) throw new Error(`Rampart.exe stopped on its own while starting (${this.exited}).`);
      const said = this.speech.since(m);
      if (said.some((p) => /hostname/i.test(p) && /\bedit\b/i.test(p))) break;
      if (Date.now() - t0 > 90000) {
        const f = await readUia(this.proc.pid).catch((e) => ({ readerError: e.message }));
        throw new Error(`Rampart.exe started, but NVDA did not say 'Hostname edit' within 90 seconds. It said: ${this.speech.heard(m)}. UI Automation sees focus: ${JSON.stringify(f)}`);
      }
      await delay(200);
    }
    await this.speech.quiet();
    const f = await readUia(this.proc.pid);
    if (!f.focusInApp || f.focusId !== "HostBox") {
      throw new Error(`After start, focus should be on the hostname box inside Rampart, but UI Automation says ${JSON.stringify(f)}.`);
    }
  }

  /** Stops the Rampart.exe this test started. Throws if it is still running 10 seconds later. */
  async stop() {
    const proc = this.proc;
    this.proc = null;
    if (proc && this.exited === null) {
      proc.kill();
      const t0 = Date.now();
      while (this.exited === null && Date.now() - t0 < 10000) await delay(100);
      if (this.exited === null) { try { proc.kill(); } catch { /* reported below */ } }
      if (this.exited === null) throw new Error(`Rampart.exe (pid ${proc.pid}) did not exit within 10 seconds of being stopped, so the next test could talk to the wrong window.`);
    }
  }

  /** Starts counting LiveRegionChanged events in this Rampart window. */
  async watchLiveRegions() {
    const w = new LiveRegionWatcher(this.proc.pid);
    try {
      await w.ready();
    } catch (e) {
      w.stop();
      throw e;
    }
    return w;
  }

  async focus() {
    const f = await readUia(this.proc.pid);
    if (!f.focusInApp) throw new Error(`Keyboard focus left Rampart (UI Automation says ${JSON.stringify(f)}). Nothing was pressed.`);
    return f;
  }

  /** Tab, sent through NVDA. Returns the phrases NVDA said for the control that took focus. */
  async tab(what) {
    await this.focus();
    const m = this.speech.mark();
    await nvda.press("Tab", { capture: false });
    const said = await this.speech.waitFor(m, [], `anything after Tab (${what})`);
    return { mark: m, said };
  }

  /**
   * Tabs until UI Automation says focus is on the control id. Returns what NVDA said after the last Tab
   * (null if focus was already there). Fails after maxSteps.
   */
  async tabTo(id, maxSteps = 12) {
    let last = null;
    for (let i = 0; i < maxSteps; i++) {
      const f = await this.focus();
      if (f.focusId === id) return last;
      last = await this.tab(`moving towards ${id}`);
    }
    const f = await this.focus();
    throw new Error(`Tab did not reach '${id}' within ${maxSteps} presses. Focus is on '${f.focusId || f.focusName}'.`);
  }

  /**
   * An arrow key, sent through NVDA, only while focus is on one of the scope choices (an arrow there only moves focus
   * between them). Returns the mark and what NVDA said.
   */
  async arrow(key, what) {
    const f = await this.focus();
    if (!["StandardScope", "AssessmentScope"].includes(f.focusId)) {
      throw new Error(`Test safety stop: ${key} was meant for a scope choice, but focus is on '${f.focusId || f.focusName}'. Nothing was pressed.`);
    }
    const m = this.speech.mark();
    await nvda.press(key, { capture: false });
    const said = await this.speech.waitFor(m, [], `anything after ${key} (${what})`);
    return { mark: m, said };
  }

  /** Space, sent through NVDA, only after UI Automation confirms focus is on the named control. */
  async space(id) {
    const f = await this.focus();
    for (const rule of NEVER_ACTIVATE) {
      if (rule.match(f)) throw new Error(`Test safety stop: Space was about to be pressed on '${f.focusId || f.focusName}', and ${rule.why}. Nothing was pressed.`);
    }
    if (f.focusId !== id) {
      throw new Error(`Test safety stop: Space was meant for '${id}', but focus is on '${f.focusId || f.focusName}'. Nothing was pressed.`);
    }
    const m = this.speech.mark();
    await nvda.press("Space", { capture: false });
    return m;
  }

  /**
   * Types the CI-only private test name into the hostname box (which must have focus), then reads the box back.
   * Throws before Check can be pressed if the box does not hold exactly that name.
   */
  async typePrivateHost(host) {
    const f = await this.focus();
    if (f.focusId !== "HostBox") throw new Error(`Test safety stop: about to type '${host}' but focus is on '${f.focusId}'. Nothing was typed.`);
    await nvda.type(host, { capture: false });
    const t0 = Date.now();
    for (;;) {
      const now = await readUia(this.proc.pid);
      if (now.hostText === host) return;
      if (Date.now() - t0 > 10000) {
        throw new Error(`Test safety stop: the hostname box holds '${now.hostText}', not exactly '${host}', so Check was not pressed (a dropped key could make a different name that leaves this machine).`);
      }
      await delay(300);
    }
  }
}

/**
 * Counts UI Automation LiveRegionChanged events in one Rampart window, through "UiaReader watch" (read only).
 * NVDA can merge two announcements that come back to back into one phrase, so the count of announcements is
 * read here, from the app, not from the speech.
 */
export class LiveRegionWatcher {
  /** @type {string[]} */
  events = [];
  #proc;
  #ready;
  #failed = null;

  constructor(pid) {
    this.#proc = spawn(readerPath(), ["watch", String(pid)],
      { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    let stderr = "";
    this.#proc.stderr.on("data", (d) => { stderr += d; });
    this.#ready = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`The LiveRegionChanged counter did not start within 30 seconds. ${stderr}`.trim())), 30000);
      createInterface({ input: this.#proc.stdout }).on("line", (line) => {
        if (line === "READY") { clearTimeout(t); resolve(); }
        else if (line.startsWith("EVENT ")) this.events.push(line.slice(6));
        else if (line.startsWith("ERROR ")) { clearTimeout(t); this.#failed = line.slice(6); reject(new Error(`The LiveRegionChanged counter failed: ${this.#failed}`)); }
      });
      this.#proc.once("error", (e) => {
        clearTimeout(t);
        if (!this.#failed) { this.#failed = `it could not be started (${e.message})`; reject(new Error(`The LiveRegionChanged counter ${this.#failed}. Check that nvda.yml built tests/nvda/uia-reader.`)); }
      });
      this.#proc.once("exit", (code) => { clearTimeout(t); if (!this.#failed) { this.#failed = `it stopped (exit ${code}). ${stderr}`.trim(); reject(new Error(`The LiveRegionChanged counter ${this.#failed}`)); } });
    });
  }

  ready() { return this.#ready; }

  /** How many events the given automation id raised so far. Throws if the counter has stopped. */
  count(id) {
    if (this.#failed) throw new Error(`The LiveRegionChanged counter is not running (${this.#failed}), so announcements cannot be counted.`);
    return this.events.filter((e) => e === id).length;
  }

  stop() { this.#failed ??= "stopped by the test"; try { this.#proc.kill(); } catch { /* already gone */ } }
}
