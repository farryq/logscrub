import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { Severity } from "./auditor.js";

export interface BaseFinding {
  file: string;
  line: number;
  rule: string;
  severity: Severity;
  message: string;
  fix: string;
}

export interface ToolConfig {
  ignoreRules?: string[];
  failOn?: Severity;
  baseline?: string;
}

export interface BaselineFile {
  tool: string;
  version: string;
  generatedAt: string;
  fingerprints: string[];
}

export function findingFingerprint(f: Pick<BaseFinding, "file" | "rule" | "message">): string {
  return `${f.file}|${f.rule}|${f.message}`;
}

export function saveBaseline(filePath: string, findings: BaseFinding[]): void {
  const payload: BaselineFile = {
    tool: "logscrub",
    version: "0.1.0",
    generatedAt: new Date().toISOString(),
    fingerprints: Array.from(new Set(findings.map(findingFingerprint))).sort(),
  };
  fs.writeFileSync(filePath, JSON.stringify(payload, null, 2) + "\n", "utf8");
}

export function loadBaseline(filePath: string): Set<string> {
  if (!fs.existsSync(filePath)) return new Set();
  const data = JSON.parse(fs.readFileSync(filePath, "utf8")) as Partial<BaselineFile>;
  return new Set(Array.isArray(data.fingerprints) ? data.fingerprints : []);
}

export function filterFindings<T extends BaseFinding>(
  findings: T[],
  options: { baseline?: Set<string>; ignoreRules?: string[] }
): { findings: T[]; suppressedCount: number } {
  const ignored = new Set((options.ignoreRules ?? []).map((r) => r.trim().toUpperCase()).filter(Boolean));
  const kept: T[] = [];
  let suppressedCount = 0;

  for (const f of findings) {
    if (ignored.has(f.rule.toUpperCase())) {
      suppressedCount++;
      continue;
    }
    if (options.baseline && options.baseline.has(findingFingerprint(f))) {
      suppressedCount++;
      continue;
    }
    kept.push(f);
  }
  return { findings: kept, suppressedCount };
}

export function loadToolConfig(startDir = process.cwd()): ToolConfig {
  const candidate = path.join(path.resolve(startDir), ".logscrubrc.json");
  if (!fs.existsSync(candidate)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(candidate, "utf8")) as ToolConfig;
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function parseDisabledRules(line: string, toolName: string): Set<string> | null {
  const re = new RegExp(`${toolName}-disable(?:-next-line|-line)?(?:\\s+([A-Z0-9,\\s_-]+))?`, "i");
  const m = line.match(re);
  if (!m) return null;
  if (!m[1] || !m[1].trim()) return new Set(["*"]);
  return new Set(
    m[1]
      .split(/[,\s]+/)
      .map((r) => r.trim().toUpperCase())
      .filter(Boolean)
  );
}

export function collectInlineSuppressions(content: string, toolName = "logscrub"): Map<number, Set<string>> {
  const map = new Map<number, Set<string>>();
  const lines = content.split(/\r?\n/);
  const nextRe = new RegExp(`${toolName}-disable-next-line`, "i");
  const sameRe = new RegExp(`${toolName}-disable-line`, "i");

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    if (nextRe.test(raw)) {
      const rules = parseDisabledRules(raw, toolName);
      if (rules) map.set(lineNo + 1, rules);
    } else if (sameRe.test(raw)) {
      const rules = parseDisabledRules(raw, toolName);
      if (rules) map.set(lineNo, rules);
    }
  });
  return map;
}

export function applyInlineSuppressions<T extends BaseFinding>(
  findings: T[],
  fileContents: Map<string, string>,
  toolName = "logscrub"
): { findings: T[]; suppressedCount: number } {
  const cache = new Map<string, Map<number, Set<string>>>();
  const kept: T[] = [];
  let suppressedCount = 0;

  for (const f of findings) {
    const text = fileContents.get(f.file);
    if (!text) {
      kept.push(f);
      continue;
    }
    let supMap = cache.get(f.file);
    if (!supMap) {
      supMap = collectInlineSuppressions(text, toolName);
      cache.set(f.file, supMap);
    }
    const lineSup = supMap.get(f.line);
    if (lineSup && (lineSup.has("*") || lineSup.has(f.rule.toUpperCase()))) {
      suppressedCount++;
      continue;
    }
    kept.push(f);
  }
  return { findings: kept, suppressedCount };
}

export function getStagedFiles(cwd = process.cwd()): string[] {
  try {
    const out = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACM"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    return out
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
      .map((rel) => path.resolve(cwd, rel))
      .filter((abs) => fs.existsSync(abs) && fs.statSync(abs).isFile());
  } catch {
    return [];
  }
}
