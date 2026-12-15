import fs from "node:fs";
import path from "node:path";

export type Severity = "critical" | "high" | "medium" | "low";
export interface Finding { file: string; line: number; rule: string; severity: Severity; message: string; fix: string; }
export interface AuditReport { scannedFiles: number; totalFindings: number; bySeverity: Record<Severity, number>; findings: Finding[]; }

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", "__pycache__", ".next"]);
const CODE_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".rb", ".java", ".php"]);
const LOG_CALL_RE = /\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|warn|error|debug|trace)|logging\.(?:info|warning|error|debug)|log\.(?:Print|Printf|Println)|fmt\.Print)/i;

export function lintLogSource(content: string, fileLabel = "server.ts"): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split(/\r?\n/);

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#")) return;
    if (!LOG_CALL_RE.test(raw)) return;

    if (/\b(?:authorization|bearer|access_?token|refresh_?token|id_?token|api_?key|secret)\b/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "LOG001-AUTH-TOKEN-LOGGED", severity: "critical", message: "Log statement may print Authorization header, API key, or bearer token.", fix: "Redact or omit credentials before logging (e.g. pino redact paths)." });
    }
    if (/\b(?:password|passwd|pwd|passphrase)\b/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "LOG002-PASSWORD-LOGGED", severity: "critical", message: "Log statement references a password variable.", fix: "Never log plaintext passwords or password hashes." });
    }
    if (/\b(?:req\.headers|request\.headers|req\.body|request\.body)\b(?!\.(?:user-agent|content-type))/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "LOG003-RAW-REQUEST-LOGGED", severity: "high", message: "Logging entire req.headers or req.body leaks cookies, tokens, and user PII.", fix: "Allowlist specific non-sensitive fields (e.g. method, path, statusCode, requestId)." });
    }
    if (/\bprocess\.env\b|\bos\.environ\b/.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "LOG004-ENV-DUMP-LOGGED", severity: "critical", message: "Dumping process.env / os.environ to logs exposes all runtime secrets.", fix: "Log only non-sensitive config flags such as NODE_ENV or PORT." });
    }
    if (/\b(?:cookie|set-cookie|session_?id|sessionId)\b/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "LOG005-SESSION-COOKIE-LOGGED", severity: "high", message: "Logging cookies or session IDs enables session hijacking from log aggregators.", fix: "Strip session identifiers before writing log lines." });
    }
        if (/\bJSON\.stringify\s*\(\s*(?:req|request|err\.config)\b/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "LOG007-STRINGIFY-FULL-REQUEST", severity: "high", message: "JSON.stringify(req/err.config) dumps Authorization headers and request secrets into logs.", fix: "Extract and log only safe fields (status, url, method, message)." });
    }
    if (/\b(?:private_?key|jwt|client_?secret|db_?url|database_?url)\b/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "LOG008-INFRA-SECRET-LOGGED", severity: "critical", message: "Log statement references private key, JWT, client secret, or database URL.", fix: "Never log connection strings or signing secrets." });
    }
if (/\b(?:ssn|social_security|credit_?card|cardNumber|cvv)\b/i.test(raw)) {
      findings.push({ file: fileLabel, line: lineNo, rule: "LOG006-PII-FINANCIAL-LOGGED", severity: "critical", message: "Log statement references regulated PII/PCI fields (SSN, credit card, CVV).", fix: "Mask or exclude PCI/PII fields from application logs." });
    }
  });

  return findings;
}

export function buildReport(findings: Finding[], scannedFiles: number): AuditReport {
  const bySeverity: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) bySeverity[f.severity]++;
  return { scannedFiles, totalFindings: findings.length, bySeverity, findings };
}

export function auditPath(targetPath: string): AuditReport {
  const abs = path.resolve(targetPath);
  const stat = fs.statSync(abs);
  const files: string[] = [];
  if (stat.isFile()) files.push(abs);
  else {
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (SKIP_DIRS.has(e.name)) continue;
        const full = path.join(dir, e.name);
        if (e.isDirectory()) walk(full);
        else if (e.isFile() && CODE_EXTS.has(path.extname(e.name).toLowerCase())) files.push(full);
      }
    };
    walk(abs);
  }
  const baseDir = stat.isDirectory() ? abs : path.dirname(abs);
  const findings: Finding[] = [];
  for (const fp of files.sort()) {
    findings.push(...lintLogSource(fs.readFileSync(fp, "utf8"), path.relative(baseDir, fp) || path.basename(fp)));
  }
  return buildReport(findings, files.length);
}

export interface ScrubResult {
  scrubbed: string;
  redactions: number;
}

const SCRUB_PATTERNS: Array<[RegExp, string]> = [
  [/\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*/gi, "Bearer [REDACTED_TOKEN]"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, "[REDACTED_JWT]"],
  [/\b(?:AKIA[0-9A-Z]{16}|sk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|whsec_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{20,})\b/g, "[REDACTED_API_KEY]"],
  [/([a-z][a-z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi, "$1[REDACTED_PASS]$3"],
  [/("(?:password|passwd|secret|token|access_token|refresh_token|authorization|api_key|apiKey|cookie|set-cookie|cvv)"\s*:\s*")([^"]+)(")/gi, "$1[REDACTED]$3"],
  [/(\b(?:password|passwd|secret|token|api_key|authorization)\s*=\s*)([^\s&;,"']+)/gi, "$1[REDACTED]"],
  [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[REDACTED_EMAIL]"],
];

export function scrubLogText(input: string): ScrubResult {
  let redactions = 0;
  let scrubbed = input;
  for (const [re, replacement] of SCRUB_PATTERNS) {
    scrubbed = scrubbed.replace(re, (...args) => {
      redactions++;
      if (replacement.includes("$1")) {
        return replacement
          .replace("$1", String(args[1] ?? ""))
          .replace("$3", String(args[3] ?? ""));
      }
      return replacement;
    });
  }
  return { scrubbed, redactions };
}

export function generatePinoRedactConfig(): string {
  return JSON.stringify(
    {
      redact: {
        paths: [
          "req.headers.authorization",
          "req.headers.cookie",
          "res.headers['set-cookie']",
          "*.password",
          "*.passwd",
          "*.secret",
          "*.token",
          "*.accessToken",
          "*.refreshToken",
          "*.apiKey",
          "*.creditCard",
          "*.ssn",
        ],
        censor: "[REDACTED]",
      },
    },
    null,
    2
  );
}

export function buildDemoReport(): AuditReport {
  const demo = `console.log("Auth header:", req.headers.authorization);
logger.info("Login attempt", { email, password });
logger.debug("Incoming request", req.body);
console.log(process.env);
logger.info("Session started", { sessionId, creditCard });
`;
  return buildReport(lintLogSource(demo, "src/auth.ts"), 1);
}
