// CODEMAP FILE: tests/nvda/test/rampart.nvda.test.js
// Product: Rampart (oli-site-check), read-only public-surface hostname checker
// Role: What the NVDA screen reader really says in the real Rampart.exe: the two permission boxes, Check this hostname, the results list, the assertive note after a press with a box missing, the polite status line after a finished check (CI only), and the Tab order.
// Called by: npm test in tests/nvda (.github/workflows/nvda.yml).
// Calls: Guidepup NVDA (NVDA 2026.3.2 bundle), lib/speech.js, lib/rampart.js, known-problems.txt.
// Invariants: Throwaway GitHub runners only, never a person's own PC. No test reaches the Internet: offline tests type nothing (an empty hostname is refused before any lookup), and the one check that starts uses a name the CI hosts file maps to private addresses only. Key words are matched, never whole sentences, punctuation or counts of words.
// Map: docs/CODEMAP.md
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { promises as dns } from "node:dns";
import { isIP } from "node:net";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import guidepup from "@guidepup/guidepup";
import { SpeechLog, norm } from "../lib/speech.js";
import { Rampart } from "../lib/rampart.js";

const { nvda } = guidepup;
const here = dirname(fileURLToPath(import.meta.url));
const artifacts = process.env.RAMPART_NVDA_ARTIFACTS ?? join(here, "..", "nvda-artifacts");
const onCi = process.env.CI === "true";

if (!onCi) {
  throw new Error("These tests start the NVDA screen reader and Rampart.exe. They run only on a throwaway GitHub runner (CI=true), never on a person's own PC.");
}

const speech = new SpeechLog();
let app;
/** What each check heard, printed at the end so the run log holds the exact phrases. */
const heardFor = [];
/** Problems the checks found, compared with known-problems.txt at the end. */
const found = new Set();
/** Set when the results-list check finished, so the known-problems check never mistakes a check that did not run for a fix. */
let listProbeRan = false;
/** NVDA names the role last: "<name>, list" or just "list". */
const isListPhrase = (p) => /(^|, )list$/i.test(p.trim());

const BOX1 = ["I operate this hostname", "check box"];
const BOX2 = ["I will not use this program", "check box"];
const CHECK = ["Check this hostname", "button"];

before(async () => {
  mkdirSync(artifacts, { recursive: true });
  await nvda.start({ capture: false });
  const nvdaExe = process.env.RAMPART_NVDA_EXE;
  if (!nvdaExe) throw new Error("RAMPART_NVDA_EXE is not set to the bundle's nvda.exe. The workflow sets it after the signature check.");
  await speech.connect(nvdaExe);
});

after(async () => {
  writeFileSync(join(artifacts, "spoken-phrases.txt"), speech.dump());
  speech.close();
  try { await nvda.stop(); } catch { /* NVDA already stopped; nothing else to clean up */ }
  console.log("\nWhat NVDA said for each check:");
  for (const h of heardFor) console.log(`  ${h.check}: ${h.said.map((s) => `'${s}'`).join(" then ")}`);
});

beforeEach(async () => {
  app = new Rampart(speech);
  await app.start();
});

afterEach(async () => { await app.stop(); });

function record(check, said) { heardFor.push({ check, said }); }

/** The phrase that names the control, or a loud failure quoting everything heard. */
function phraseWith(said, words, what) {
  const p = said.find((s) => words.every((w) => norm(s).includes(norm(w))));
  assert.ok(p, `NVDA did not say ${what}. It said: ${said.map((s) => `'${s}'`).join(" then ") || "(nothing at all)"}`);
  return p;
}

async function checkBox(id, words, label) {
  const t = await app.tabTo(id);
  assert.ok(t, `Focus was already on ${id} at start, so NVDA was never asked to read it.`);
  const said = await speech.waitFor(t.mark, [...words, "not checked"], `${label} with 'check box' and 'not checked'`);
  record(`${label} on Tab`, said);
  const m = await app.space(id);
  const after = await speech.waitFor(m, ["checked"], `'checked' after Space on ${label}`);
  record(`${label} after Space`, after);
  assert.ok(after.some((s) => /\bchecked\b/i.test(s) && !/not checked/i.test(s)),
    `After Space on ${label} NVDA did not say 'checked' on its own. It said: ${after.map((s) => `'${s}'`).join(" then ")}`);
}

test("the first permission box says its name, check box and not checked, and Space makes it say checked", async () => {
  await checkBox("PermissionBox", BOX1, "'I operate this hostname' check box");
});

test("the second permission box says its name, check box and not checked, and Space makes it say checked", async () => {
  await checkBox("LawBox", BOX2, "'I will not use this program' check box");
});

test("Check this hostname says its name and button", async () => {
  const t = await app.tabTo("RunButton");
  const said = await speech.waitFor(t.mark, CHECK, "'Check this hostname' and 'button'");
  record("Check this hostname on Tab", said);
});

test("Tab goes from box 1 to box 2 to Check this hostname, then onward to Open report", async () => {
  const t = await app.tabTo("PermissionBox");
  phraseWith(t.said, BOX1, "'I operate this hostname check box' when Tab reached box 1");
  const steps = [{ want: BOX2, what: "'I will not use this program check box' after box 1" },
    { want: CHECK, what: "'Check this hostname button' after box 2" },
    { want: ["Open report", "button"], what: "'Open report button' after Check this hostname" }];
  const order = [t.said];
  for (const s of steps) {
    const { mark } = await app.tab(s.what);
    const said = await speech.waitFor(mark, s.want, s.what);
    order.push(said);
  }
  record("Tab order from box 1", order.flat());
});

test("a press with a box missing speaks the assertive permission note", async () => {
  await app.tabTo("RunButton");
  const m = await app.space("RunButton");
  const said = await speech.waitFor(m, ["Nothing was checked", "tick the first box"], "the permission note ('Nothing was checked ... tick the first box')");
  record("Check pressed with no box ticked", said);
});

test("the results list says its name and list", async () => {
  // The results list is not in the Tab order, so walk to it with NVDA object navigation from the focused control,
  // the way a screen-reader user explores a window. Each step waits for NVDA to speak (it may say nothing at the
  // end of a group), and the walk climbs to the containing object when a step says nothing new.
  const m = speech.mark();
  const step = async (command, name) => {
    const s = speech.mark();
    await nvda.perform(nvda.keyboardCommands[command], { capture: false });
    try { await speech.waitFor(s, [], `anything after ${name}`, 5000); } catch { /* recorded below as (nothing) */ }
    const said = speech.since(s);
    walk.push(`${name}: ${said.join(" / ") || "(nothing)"}`);
    return said;
  };
  const walk = [];
  await step("moveToFocusObject", "move to focus");
  let sawList = false;
  for (let i = 0; i < 30 && !sawList; i++) {
    const said = await step("moveToNextObject", "next object");
    sawList = said.some(isListPhrase);
    if (!sawList && said.length === 0) {
      const up = await step("moveToContainingObject", "containing object");
      if (up.length === 0) break;
    }
  }
  console.log(`Object navigation walk:\n  ${walk.join("\n  ")}`);
  const all = speech.since(m);
  record("Object navigation towards the results list", all);
  const listPhrase = all.find(isListPhrase);
  if (!listPhrase) {
    found.add("results list | NVDA object navigation does not reach it");
  } else if (!/findings|results/i.test(listPhrase)) {
    found.add("results list | NVDA says 'list' with no name");
  }
  listProbeRan = true;
});

test("after a finished private-name check the polite status line is spoken once", { skip: onCi ? false : "Needs the CI hosts-file entry for a private test name." }, async () => {
  const host = process.env.RAMPART_UI_PRIVATE_HOST;
  assert.ok(host, "RAMPART_UI_PRIVATE_HOST is not set. nvda.yml must add the hosts-file entry and set it before the tests.");
  const addrs = await dns.lookup(host, { all: true });
  const privateOnly = addrs.length > 0 && addrs.every((a) => a.address === "10.255.255.1" || a.address === "fd00::1");
  assert.ok(privateOnly, `Test safety stop: ${host} resolves to ${addrs.map((a) => a.address).join(", ") || "nothing"}, not the private test addresses only. Nothing was started.`);
  assert.ok(isIP(addrs[0].address));

  await app.typePrivateHost(host);
  for (const id of ["PermissionBox", "LawBox"]) {
    await app.tabTo(id);
    const m = await app.space(id);
    await speech.waitFor(m, ["checked"], `'checked' after Space on ${id}`);
  }
  await app.tabTo("RunButton");
  const m = await app.space("RunButton");
  const words = ["only points at private or reserved addresses"];
  await speech.waitFor(m, words, "the status line ('That hostname only points at private or reserved addresses ...')", 30000);
  // Give any repeat time to arrive, then count.
  await new Promise((r) => setTimeout(r, 4000));
  await speech.quiet();
  const said = speech.since(m);
  record("Status after the private-name check", said);
  const times = said.filter((s) => norm(s).includes(norm(words[0]))).length;
  assert.equal(times, 1, `NVDA said the status line ${times} times after one finished check, expected once. It said: ${said.map((s) => `'${s}'`).join(" then ")}`);
});

test("known-problems.txt matches what NVDA found, both ways", () => {
  assert.ok(listProbeRan, "The results-list check did not finish, so known-problems.txt cannot be compared. See that check's failure above.");
  const listed = new Set(readFileSync(join(here, "..", "known-problems.txt"), "utf8").split(/\r?\n/)
    .map((l) => l.trim()).filter((l) => l && !l.startsWith("#")));
  const fresh = [...found].filter((p) => !listed.has(p));
  const fixed = [...listed].filter((p) => !found.has(p));
  assert.ok(fresh.length === 0 && fixed.length === 0,
    (fresh.length ? `NVDA found a problem that known-problems.txt does not list: ${fresh.join("; ")}. Fix it in Rampart, or list it with a proposed fix. ` : "") +
    (fixed.length ? `known-problems.txt lists a problem NVDA no longer finds: ${fixed.join("; ")}. It looks fixed: delete that line so the list only shrinks.` : ""));
});
