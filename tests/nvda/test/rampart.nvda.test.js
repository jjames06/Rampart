// CODEMAP FILE: tests/nvda/test/rampart.nvda.test.js
// Product: Rampart (oli-site-check), read-only public-surface hostname checker
// Role: What the NVDA screen reader really says in the real Rampart.exe: the two permission boxes, Check this hostname, the scope choices (one group named Scope, arrow keys between them), that the empty results list is not offered before a check, the permission note after a press with a box missing (assertive, read through UI Automation), the status line after a private-name check that Rampart's private-address rule stops (polite, raised once and spoken once, no live announcement from any other control, then the permission note assertive after a second press with the boxes cleared; CI only), and the Tab order.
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
import { Rampart, readUia } from "../lib/rampart.js";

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
/** NVDA names the role last: "<name>, list", "<name> list" or just "list". */
const isListPhrase = (p) => /\blist$/i.test(p.trim());
/** A button NVDA reads with no name: "button" or "button, unavailable". */
const isBareButton = (p) => /^button(, unavailable)?$/i.test(p.trim());
/** A list NVDA reads with no name at all. */
const isBareList = (p) => /^list$/i.test(p.trim());
/** The status line's words at start. In Rampart's window it is the object just before the results list. */
const STATUS_AT_START = "No check has been run yet";

/** Rejects if the promise has not settled within ms, with a plain message. */
function within(ms, promise, what) {
  let t;
  return Promise.race([promise, new Promise((_, reject) => { t = setTimeout(() => reject(new Error(`${what} did not finish within ${ms / 1000} seconds.`)), ms); })])
    .finally(() => clearTimeout(t));
}

function writeLog() { writeFileSync(join(artifacts, "spoken-phrases.txt"), speech.dump()); }

const BOX1 = ["I operate this hostname", "check box"];
const BOX2 = ["I will not use this program", "check box"];
const CHECK = ["Check this hostname", "button"];

before(async () => {
  mkdirSync(artifacts, { recursive: true });
  const starting = nvda.start({ capture: false });
  try {
    await within(60000, starting, "Starting NVDA (Guidepup nvda.start)");
  } catch (e) {
    // If NVDA does come up later, stop it, so nothing is left running; --test-force-exit then ends the run.
    starting.then(() => nvda.stop()).catch(() => { /* it never started, so there is nothing to stop */ });
    throw e;
  }
  const nvdaExe = process.env.RAMPART_NVDA_EXE;
  if (!nvdaExe) throw new Error("RAMPART_NVDA_EXE is not set to the bundle's nvda.exe. The workflow sets it after the signature check.");
  await speech.connect(nvdaExe);
});

after(async () => {
  writeLog();
  speech.close();
  try { await nvda.stop(); } catch { /* NVDA already stopped; nothing else to clean up */ }
  console.log("\nWhat NVDA said for each check:");
  for (const h of heardFor) console.log(`  ${h.check}: ${h.said.map((s) => `'${s}'`).join(" then ")}`);
});

/** Set when a Rampart.exe would not stop: every later test then fails at once instead of talking to the wrong window. */
let brokenRun = null;

beforeEach(async () => {
  if (brokenRun) throw new Error(`Not started: ${brokenRun} The remaining checks cannot be trusted in this run.`);
  app = new Rampart(speech);
  await app.start();
});

afterEach(async () => {
  try {
    writeLog();
  } finally {
    try { await app.stop(); } catch (e) { brokenRun = e.message; throw e; }
  }
});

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
  const after = await speech.waitFor(m, ["checked"], `'checked' (not 'not checked') after Space on ${label}`, undefined, { refuse: ["not checked"] });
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

test("a press with a box missing speaks the permission note, which UI Automation reports as assertive", async () => {
  await app.tabTo("RunButton");
  const m = await app.space("RunButton");
  const said = await speech.waitFor(m, ["Nothing was checked", "tick the first box"], "the permission note ('Nothing was checked ... tick the first box')");
  record("Check pressed with no box ticked", said);
  const u = await readUia(app.proc.pid);
  assert.equal(u.noteLive, "Assertive",
    `After a press with a box missing, the permission note's live setting is ${u.noteLive}, expected Assertive, so it is heard at once. Check the NeedConsent case in Run_Click.`);
});

test("the scope choices are one group named Scope, and the arrow keys move between them", async () => {
  const t = await app.tabTo("StandardScope");
  assert.ok(t, "Focus was already on the standard scope at start, so NVDA was never asked to read it.");
  // NVDA says the group in its own phrase ("Scope, grouping"), then the choice ("Standard public-surface check, radio button, ...").
  const said = await speech.waitFor(t.mark, ["Standard public-surface check", "radio button"],
    "'Standard public-surface check' and 'radio button' when Tab reached the first scope choice");
  record("Scope choice on Tab", said);
  assert.ok(said.some((p) => /^scope, grouping$/i.test(p.trim())),
    `NVDA did not say 'Scope, grouping' when Tab entered the scope choices, so the Scope label is not tied to them. It said: ${said.map((p) => `'${p}'`).join(" then ")}`);
  const named = said.find((p) => norm(p).includes(norm("Standard public-surface check")));
  assert.ok(!norm(named).startsWith(norm("Standard public-surface check. HTTPS")),
    `NVDA read the whole paragraph as the choice's name ('${named}'). The name should be the short title, with the paragraph as its description.`);
  const down = await app.arrow("Down", "from the standard scope");
  const next = await speech.waitFor(down.mark, ["Authorized public-surface assessment", "radio button"], "'Authorized public-surface assessment radio button' after Down arrow");
  record("Scope choice after Down arrow", next);
  const u = await readUia(app.proc.pid);
  assert.equal(u.focusId, "AssessmentScope", `After Down arrow, UI Automation says focus is on '${u.focusId}', expected the authorized assessment choice.`);
  const { mark } = await app.tab("leaving the scope choices");
  const box = await speech.waitFor(mark, BOX1, "'I operate this hostname check box' after one Tab from the scope choices");
  record("One Tab after the scope choices", box);
});

test("before any check, object navigation goes past the status line without meeting an empty results list", async () => {
  // The results list is not in the Tab order, so explore with NVDA object navigation from the focused control, the
  // way a screen-reader user does. The walk only moves to the next object (never up), and starts counting at
  // Rampart's own status line, so an object in another window (the taskbar) is never mistaken for Rampart's.
  // Before 1.9.5 the empty list came right after the status line and NVDA said just 'list'.
  const u = await readUia(app.proc.pid);
  if (u.sectionList !== null) found.add("results list | the empty list is offered to screen readers before any check");
  const m = speech.mark();
  const walk = [];
  const step = async (command, name) => {
    const s = speech.mark();
    await nvda.perform(nvda.keyboardCommands[command], { capture: false });
    try { await speech.waitFor(s, [], `anything after ${name}`, 5000); } catch (e) { if (speech.lost) throw e; }
    const said = speech.since(s);
    walk.push({ name, said });
    return said;
  };
  await step("moveToFocusObject", "move to focus");
  let statusAt = -1;
  for (let i = 0; i < 30 && statusAt < 0; i++) {
    const said = await step("moveToNextObject", "next object");
    if (said.some((p) => p.includes(STATUS_AT_START))) statusAt = walk.length - 1;
    else if (said.length === 0) break;
  }
  // Past the status line to the end of the window: up to 12 objects, stopping when NVDA says nothing new
  // (the last object repeats, or nothing is said).
  const after = [];
  if (statusAt >= 0) {
    let last = "";
    for (let i = 0; i < 12; i++) {
      const said = await step("moveToNextObject", "next object after the status line");
      const text = said.join(" / ");
      if (said.length === 0 || text === last) break;
      last = text;
      after.push(...said);
    }
  }
  console.log(`Object navigation walk:\n  ${walk.map((w) => `${w.name}: ${w.said.join(" / ") || "(nothing)"}`).join("\n  ")}`);
  record("Object navigation past the status line", speech.since(m));
  assert.ok(statusAt >= 0,
    `NVDA object navigation never reached Rampart's status line ('${STATUS_AT_START}...') within 30 steps, so this check proves nothing. Walk: ${walk.map((w) => w.said.join(" / ") || "(nothing)").join(" | ")}`);
  assert.ok(after.length > 0,
    "NVDA said nothing for the objects after Rampart's status line, so this check cannot tell whether a list is there. NVDA may have gone quiet.");
  if (after.some(isBareList)) found.add("results list | NVDA says 'list' with no name");
  else if (after.some(isListPhrase)) found.add("results list | NVDA reaches an empty findings list before any check");
  if (after.some(isBareButton)) found.add("window | NVDA meets a button with no name after the status line");
  listProbeRan = true;
});

test("after a private-name check that Rampart's private-address rule stops, the polite status line is raised once and spoken once, nothing but the status line and the permission note raises a live announcement, and a second press with both boxes cleared makes the note assertive",
  { skip: onCi ? false : "Needs the CI hosts-file entry for a private test name." }, async () => {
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
    await speech.waitFor(m, ["checked"], `'checked' (not 'not checked') after Space on ${id}`, undefined, { refuse: ["not checked"] });
  }
  await app.tabTo("RunButton");
  const watcher = await app.watchLiveRegions();
  try {
    // Only the status line and the permission note are live regions. Any other id, or one the reader could not
    // read, fails here, so an announcement can never slip past the count below.
    const unexpected = () => watcher.events.filter((e) => e !== "StatusText" && e !== "ConsentNote");
    const m = await app.space("RunButton");
    const words = ["only points at private or reserved addresses"];
    await speech.waitFor(m, words, "the status line ('That hostname only points at private or reserved addresses ...')", 30000);
    // Give any repeat time to arrive, then count, both what the app raised and what NVDA said.
    await new Promise((r) => setTimeout(r, 4000));
    await speech.quiet();
    const said = speech.since(m);
    record("Status after the private-name check", said);
    assert.deepEqual(unexpected(), [],
      `UI Automation reported LiveRegionChanged from something other than the status line or the permission note: ${unexpected().join(", ")}. ` +
      "An event whose source cannot be read could hide a second announcement, so the count cannot be trusted.");
    const raised = watcher.count("StatusText");
    assert.equal(raised, 1,
      `Rampart raised LiveRegionChanged for the status line ${raised} times after one check, expected once (Run_Click announces it once when a press ends). ` +
      `Events raised: ${watcher.events.join(", ") || "none"}. NVDA can merge back-to-back announcements, so this is counted from UI Automation, not from the speech.`);
    const times = said.filter((s) => norm(s).includes(norm(words[0]))).length;
    assert.equal(times, 1, `NVDA said the status line ${times} times after one check, expected once. It said: ${said.map((s) => `'${s}'`).join(" then ")}`);
    const u = await readUia(app.proc.pid);
    assert.equal(u.statusLive, "Polite",
      `The status line's live setting is ${u.statusLive}, expected Polite, so it never cuts off the name of the box that just took focus. Check AutomationProperties.LiveSetting on StatusText.`);
    assert.equal(u.noteLive, "Polite",
      `After the check the permission note's live setting is ${u.noteLive}, expected Polite (Announce(ConsentNote, Polite) at the end of Run_Click).`);

    // The check cleared both boxes. Press Check again: the note was Polite a moment ago, so reading Assertive now
    // proves the NeedConsent case in Run_Click sets it (a fresh window starts Assertive from the XAML, which proves nothing).
    await app.tabTo("RunButton");
    const again = await app.space("RunButton");
    const missing = await speech.waitFor(again, ["Nothing was checked", "tick the first box"], "the permission note after a second press with both boxes cleared");
    record("Check pressed again after the boxes cleared", missing);
    const n = await readUia(app.proc.pid);
    assert.equal(n.noteLive, "Assertive",
      `After a press with a box missing (following a check, when the note was Polite), the permission note's live setting is ${n.noteLive}, expected Assertive. ` +
      "Check Announce(ConsentNote, AutomationLiveSetting.Assertive) in the NeedConsent case of Run_Click.");
    assert.deepEqual(unexpected(), [], `UI Automation reported LiveRegionChanged from something other than the status line or the permission note: ${unexpected().join(", ")}.`);
  } finally {
    watcher.stop();
  }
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

test("every line NVDA sent was valid JSON, so no speech was dropped", () => {
  const bad = speech.badLines;
  assert.equal(bad.count, 0,
    `NVDA sent ${bad.count} line(s) that are not valid JSON, and a dropped line could hold speech the checks above never saw. First lines: ${bad.samples.join(" | ")}`);
});
