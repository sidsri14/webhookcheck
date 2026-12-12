import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `app.post("/webhook", async (req, res) => {
  const sig = req.headers["x-signature"];
  if (!verify(sig, req.rawBody, process.env.WEBHOOK_SECRET)) return res.sendStatus(401);
  if (Math.abs(Date.now() - req.body.ts) > 300000) return res.sendStatus(400);
  if (await seen(req.body.id)) return res.sendStatus(200);
  await charge(req.body);
  res.sendStatus(200);
});`;

test("a verified receiver produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("W001 flags unverified handlers", () => {
  assert.equal(hit(`app.post("/webhook", async (req, res) => { await save(req.body); });`, "W001"), 1);
  assert.equal(hit(clean(), "W001"), 0);
});

test("W002 flags == signature compares", () => {
  assert.equal(hit(`if (sig == expected) next(); // webhook`, "W002"), 1);
  assert.equal(hit(`if (crypto.timingSafeEqual(a, b)) next(); // webhook`, "W002"), 0);
});

test("W003 flags missing replay protection", () => {
  assert.equal(hit(`app.post("/webhook", (req, res) => { verify(req); res.sendStatus(200); });`, "W003"), 1);
  assert.equal(hit(clean(), "W003"), 0);
});

test("W004 flags mutating handlers without idempotency", () => {
  assert.equal(hit(`app.post("/webhook", (req, res) => { charge(req.body); res.sendStatus(200); });`, "W004"), 1);
  assert.equal(hit(clean(), "W004"), 0);
});

test("W005 flags parse-before-verify", () => {
  assert.equal(hit(`const data = JSON.parse(req.body);\napp.post("/webhook", h);`, "W005"), 1);
  assert.equal(hit(clean(), "W005"), 0);
});

test("W006 flags hardcoded secrets", () => {
  assert.equal(hit(`whsec_abc = "sk_live_123"`, "W006"), 1);
  assert.equal(hit(clean(), "W006"), 0);
});

test("W007 flags GET webhook handlers", () => {
  assert.equal(hit(`app.get("/webhook/cb", h);`, "W007"), 1);
});

test("W008 flags self-declared examples", () => {
  assert.equal(hit(`# EXAMPLE ONLY - DO NOT USE`, "W008"), 1);
  assert.equal(hit(clean(), "W008"), 0);
});

test("one file can raise several findings", () => {
  const bad = `app.post("/webhook", async (req, res) => { await save(req.body); res.sendStatus(200); });\n# EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("W001"));
  assert.ok(rules.includes("W003"));
  assert.ok(rules.includes("W008"));
  assert.equal(report.pass, false);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.deepEqual(countBySeverity([{ severity: "medium" }, { severity: "low" }]), { high: 0, medium: 1, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`app.post("/webhook", (req, res) => { res.sendStatus(200); });`));
  assert.match(text, /W001/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists eight rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 8);
  assert.deepEqual(rules.map((r) => r.id), ["W001", "W002", "W003", "W004", "W005", "W006", "W007", "W008"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});
