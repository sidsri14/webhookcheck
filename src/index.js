// Audit webhook receiver code text for the verification gaps that turn a
// public endpoint into anyone-can-fire-it.
//
// Webhooks fail in boring, repeatable ways: no signature check at all, a
// signature compared with == instead of a constant-time compare, no
// timestamp so captures replay forever, no idempotency key so a retried
// delivery double-charges, secrets compared in cleartext, and raw bodies
// parsed before verification.
//
// It reads text with line-scoped regexes — no server, no sender, no replay
// harness. A verify/signature/idempotency mention or exempt marker on the
// line suppresses the finding. The README says so plainly: a clean report
// means "no obvious receiver gap", not "webhooks are safe".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const textLine = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) => /^\s*(#|\/\/)/.test(line) || /webhookcheck:ignore|intentional|exempt/i.test(line);
const verified = (text) => /verify|signature|hmac|timingSafeEqual|secrets\.compare|constructEvent/i.test(text);

export const RULES = [
  {
    id: "W001",
    severity: "high",
    title: "Webhook handler with no signature check",
    test(ctx) {
      const hasHandler = /\/webhook|webhook[-_ ]handler|onWebhook|handleWebhook|stripe.*webhook|webhooks?\//i.test(ctx.text);
      if (!hasHandler) return null;
      if (verified(ctx.text)) return null;
      const lines = linesWith(ctx.text, /\/webhook|onWebhook|handleWebhook/i);
      return `line(s) ${(lines.length ? lines : [1]).slice(0, 6).join(", ")} (webhook surface with no verify/signature/HMAC vocabulary anywhere)`;
    },
    fix: "Verify the provider signature (HMAC with timingSafeEqual) before touching the payload; an unverified webhook URL is a public function anyone can call.",
  },
  {
    id: "W002",
    severity: "high",
    title: "Signature compared with ==",
    test(ctx) {
      const lines = linesWith(ctx.text, /(signature|sig)\s*={2,3}[^=]|===\s*req\.(headers|body).*sign/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !/timingSafeEqual|secrets\.compare|hmac\.compare/i.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Use crypto.timingSafeEqual for signature comparison; == leaks the match byte-by-byte to a timing attacker.",
  },
  {
    id: "W003",
    severity: "high",
    title: "No timestamp / replay protection",
    test(ctx) {
      const hasHandler = /\/webhook|onWebhook|handleWebhook|constructEvent/i.test(ctx.text);
      if (!hasHandler) return null;
      if (/timestamp|tolerance|expires|Date\.now\(\)\s*[-+]|replay/i.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /\/webhook|onWebhook|handleWebhook/i);
      return `line(s) ${(lines.length ? lines : [1]).slice(0, 6).join(", ")} (no timestamp/tolerance/replay vocabulary)`;
    },
    fix: "Check the event timestamp against a tolerance window (e.g. 5 min); without it a captured payload replays forever.",
  },
  {
    id: "W004",
    severity: "medium",
    title: "No idempotency handling",
    test(ctx) {
      const mutates = /charge|payment|payout|refund|create|insert|update/i.test(ctx.text);
      if (!mutates) return null;
      if (/idempot|dedupe|\bseen\s*\(.*\.id\b/i.test(ctx.text)) return null;
      if (!/\/webhook|stripe|handler/i.test(ctx.text)) return null;
      const lines = linesWith(ctx.text, /charge|payment|create|insert/i);
      return `line(s) ${lines.slice(0, 6).join(", ")} (mutating webhook with no idempotency vocabulary)`;
    },
    fix: "Key side effects by event id and skip duplicates; providers retry deliveries, so every retried webhook runs twice.",
  },
  {
    id: "W005",
    severity: "medium",
    title: "Raw body parsed before verification",
    test(ctx) {
      const lines = linesWith(ctx.text, /JSON\.parse\s*\(\s*req\.body|req\.body\s*&&\s*JSON\.parse/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !verified(ctx.text.split(/\r?\n/).slice(0, n).join("\n")));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Verify against the raw body bytes first, then parse; parsing first means you act on data you have not authenticated.",
  },
  {
    id: "W006",
    severity: "medium",
    title: "Webhook secret hardcoded",
    test(ctx) {
      const lines = linesWith(ctx.text, /(whsec_\w*|webhook[_-]?secret\w*)\s*[:=]\s*['"][^'"]+['"]/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)) && !/process\.env|getenv|os\.environ/i.test(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Load the endpoint secret from the environment; a literal in source is in history forever.",
  },
  {
    id: "W007",
    severity: "low",
    title: "GET handler on a webhook path",
    test(ctx) {
      const lines = linesWith(ctx.text, /\.(get)\s*\(\s*["'][^"']*webhook/i);
      const real = lines.filter((n) => !commentLine(textLine(ctx.text, n)));
      return real.length ? `line(s) ${real.slice(0, 6).join(", ")}` : null;
    },
    fix: "Accept only POST on webhook paths; a GET handler answers (and logs) secrets in URLs.",
  },
  {
    id: "W008",
    severity: "low",
    title: "Example marker suggests fixture, not live receiver",
    test(ctx) {
      if (/EXAMPLE ONLY|FOR EXAMPLE|FAKE|TEST ONLY|DO NOT USE|SAMPLE (WEBHOOK|HANDLER)/i.test(ctx.text)) return "file declares itself an example";
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking gaps that tests never exercise.",
  },
];

export function auditText(text) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text };
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
  }
  return {
    schema: "webhookcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `webhookcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}
