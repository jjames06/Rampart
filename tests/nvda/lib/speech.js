// CODEMAP FILE: tests/nvda/lib/speech.js
// Product: Rampart (oli-site-check), read-only public-surface hostname checker
// Role: Hears everything NVDA says, in order and with a time, through a second controller connection that sends no keys, to the NVDA Remote Access server that the Guidepup NVDA bundle starts on 127.0.0.1:6837. Gives the tests waits that fail loudly with what NVDA really said.
// Called by: tests/nvda/test/rampart.nvda.test.js.
// Calls: node:tls, the Guidepup NVDA bundle's local relay certificate (public, shipped in the bundle).
// Invariants: Connects to 127.0.0.1 only. A line from NVDA that is not valid JSON is counted and kept (badLines), never dropped without a trace; the tests fail if any arrived. It joins in NVDA Remote's controller role ("master" in the protocol), the only role that receives speech, but sends nothing after the join and protocol messages, so it never presses a key. If the connection drops or errors, every read throws instead of reporting silence. Every wait has a time limit and its failure quotes what was heard.
// Map: docs/CODEMAP.md
import { connect } from "node:tls";
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";

const HOST = "127.0.0.1";
const PORT = 6837;

/** How long a phrase may take to arrive. Guidepup issue #212: on Windows Server 2025 the first phrase can come after Guidepup's own 1 second window. */
export const SPEECH_TIMEOUT_MS = 15000;
/** After the phrase we wait for, NVDA is treated as finished once it has said nothing new for this long. */
export const QUIET_MS = 1200;

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

/** Lower case, single spaces, so key words match however NVDA joins the parts of a phrase. */
export const norm = (s) => s.toLowerCase().replace(/\s+/g, " ").trim();

export class SpeechLog {
  /** @type {{ at: number, text: string }[]} */
  entries = [];
  #socket = null;
  #buffer = "";
  #started = Date.now();
  /** Why the speech connection was lost, or null while it is up. */
  lost = null;
  /** Lines from NVDA that were not valid JSON (the first 5 are kept, cut to 200 characters). A dropped line could hold speech. */
  badLines = { count: 0, samples: [] };

  /** Opens the second controller connection (it sends no keys). Fails plainly after 20 seconds. */
  async connect(nvdaExePath) {
    const pem = join(dirname(nvdaExePath), "userConfig", "remoteAccess", "localRelay", "NvdaRemoteRelay.pem");
    if (!existsSync(pem)) {
      throw new Error(`The NVDA bundle has no local relay certificate at ${pem}, so the tests cannot hear NVDA. Run "npx @guidepup/setup install" again.`);
    }
    const ca = readFileSync(pem);
    const deadline = Date.now() + 20000;
    let lastError = null;
    while (Date.now() < deadline) {
      try {
        await this.#open(ca);
        return;
      } catch (e) {
        lastError = e;
        await delay(500);
      }
    }
    throw new Error(`Could not connect to NVDA on ${HOST}:${PORT} within 20 seconds to hear its speech (${lastError?.message}). NVDA may not have started.`);
  }

  #open(ca) {
    return new Promise((resolve, reject) => {
      let joined = false;
      const socket = connect(PORT, HOST, { ca: [ca], checkServerIdentity: () => undefined }, () => {
        socket.write(JSON.stringify({ type: "join", connection_type: "master", channel: "guidepup" }) + "\n");
        socket.write(JSON.stringify({ type: "protocol_version", version: 2 }) + "\n");
      });
      socket.setEncoding("utf8");
      const timer = setTimeout(() => {
        if (!joined) { socket.destroy(); reject(new Error("no channel_joined reply within 5 seconds")); }
      }, 5000);
      socket.on("error", (e) => {
        clearTimeout(timer);
        if (!joined) reject(e);
        else this.lost ??= `error: ${e.message}`;
      });
      socket.on("close", () => {
        clearTimeout(timer);
        if (!joined) reject(new Error("the connection closed before NVDA answered"));
        else if (this.#socket === socket) this.lost ??= "NVDA closed the connection";
      });
      socket.on("data", (chunk) => {
        this.#buffer += chunk;
        let nl;
        while ((nl = this.#buffer.indexOf("\n")) >= 0) {
          const line = this.#buffer.slice(0, nl).trim();
          this.#buffer = this.#buffer.slice(nl + 1);
          if (!line) continue;
          let msg;
          try {
            msg = JSON.parse(line);
          } catch (e) {
            this.badLines.count++;
            if (this.badLines.samples.length < 5) this.badLines.samples.push(`${line.slice(0, 200)} (${e.message})`);
            continue;
          }
          if (msg.type === "channel_joined" && !joined) {
            joined = true;
            clearTimeout(timer);
            this.#socket = socket;
            resolve();
          } else if (msg.type === "speak" && Array.isArray(msg.sequence)) {
            const text = msg.sequence.filter((p) => typeof p === "string").map((p) => p.replace(/\s+/g, " ").trim()).filter(Boolean).join(", ");
            if (text) this.entries.push({ at: Date.now(), text });
          }
        }
      });
    });
  }

  close() {
    const s = this.#socket;
    this.#socket = null;
    try { s?.destroy(); } catch { /* already closed */ }
  }

  /** Throws if the speech connection dropped, so silence is never reported when the tests simply stopped hearing. */
  #alive() {
    if (this.lost) throw new Error(`The tests lost the NVDA speech connection (${this.lost}), so they cannot tell what NVDA said. NVDA may have stopped.`);
  }

  /** A position in the log. Waits look only at what NVDA said after it. */
  mark() { return this.entries.length; }

  /** Everything said since the mark, one phrase per item. */
  since(mark) { this.#alive(); return this.entries.slice(mark).map((e) => e.text); }

  /** Everything said since the mark, quoted for a failure message. */
  heard(mark) {
    const said = this.entries.slice(mark).map((e) => e.text);
    return said.length === 0 ? "(nothing at all)" : said.map((s) => `'${s}'`).join(" then ");
  }

  /** The whole log with times, for the artifact. */
  dump() {
    return this.entries.map((e) => `${((e.at - this.#started) / 1000).toFixed(2).padStart(8)}s  ${e.text}`).join("\n") + "\n";
  }

  /**
   * Waits until one phrase said since the mark contains every key word (any case) and none of the refused words,
   * then until NVDA has been quiet for QUIET_MS so the rest of that announcement is in. Returns the phrases said
   * since the mark. refuse lets a wait for "checked" ignore "not checked".
   * Fails with: NVDA did not say <what>. It said: <every phrase since the mark>.
   */
  async waitFor(mark, words, what, timeoutMs = SPEECH_TIMEOUT_MS, { refuse = [] } = {}) {
    const want = words.map(norm);
    const no = refuse.map(norm);
    const hit = () => this.since(mark).some((p) => want.every((w) => norm(p).includes(w)) && !no.some((w) => norm(p).includes(w)));
    this.#alive();
    const t0 = Date.now();
    while (!hit()) {
      if (Date.now() - t0 > timeoutMs) {
        throw new Error(`NVDA did not say ${what} within ${timeoutMs / 1000} seconds. It said: ${this.heard(mark)}`);
      }
      await delay(100);
    }
    await this.quiet();
    return this.since(mark);
  }

  /** Waits until NVDA has said nothing new for QUIET_MS. Gives up after 20 seconds of constant speech, loudly. */
  async quiet(ms = QUIET_MS, limitMs = 20000) {
    const t0 = Date.now();
    for (;;) {
      this.#alive();
      const last = this.entries.at(-1)?.at ?? 0;
      if (Date.now() - last >= ms) return;
      if (Date.now() - t0 > limitMs) throw new Error(`NVDA kept talking for ${limitMs / 1000} seconds without a pause. Last phrase: '${this.entries.at(-1)?.text}'`);
      await delay(100);
    }
  }
}
