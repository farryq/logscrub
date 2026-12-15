import fs from "node:fs";
import path from "node:path";
import { auditPath, buildDemoReport, generatePinoRedactConfig, scrubLogText } from "./auditor.js";
import { applyInlineSuppressions, filterFindings, getStagedFiles, loadBaseline, loadToolConfig, saveBaseline } from "./baseline.js";
import { renderMarkdown, renderSarif, renderTerminal } from "./reporter.js";

function argValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 ? args[idx + 1] : undefined;
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.includes("-h") || args.includes("--help")) {
    console.log(`logscrub v0.3.0 — Zero-dependency log leak auditor & live log redactor

Usage:
  logscrub [path] [--json | --sarif | --markdown]
               [--save-baseline <file>] [--baseline <file>]
               [--staged] [--quiet] [--ignore-rules R1,R2] [--output <file>] [--fail-on critical|high|medium|low]
  logscrub [logfile] --scrub [--output <clean.log>]   # also supports stdin: cat app.log | logscrub --scrub
  logscrub --pino-redact                              # print production Pino redaction config
  logscrub --demo`);
    return;
  }

  if (args.includes("--pino-redact")) {
    console.log(generatePinoRedactConfig());
    return;
  }

  if (args.includes("--scrub")) {
    const out = argValue(args, "--output");
    const fileArg = args.find((a, i) => !a.startsWith("-") && !["--output"].includes(args[i - 1] ?? ""));
    const rawText = fileArg ? fs.readFileSync(path.resolve(fileArg), "utf8") : fs.readFileSync(0, "utf8");
    const { scrubbed } = scrubLogText(rawText);
    if (out) {
      fs.writeFileSync(path.resolve(out), scrubbed, "utf8");
    } else {
      process.stdout.write(scrubbed);
    }
    return;
  }

  const isDemo = args.includes("--demo");
  const isJson = args.includes("--json");
  const isSarif = args.includes("--sarif");
  const isMarkdown = args.includes("--markdown");
  const isStaged = args.includes("--staged");
  const isQuiet = args.includes("--quiet");
  const saveBaselinePath = argValue(args, "--save-baseline");
  const outputPath = argValue(args, "--output");
  const target = args.find((a, i) => !a.startsWith("-") && !["--save-baseline", "--baseline", "--ignore-rules", "--output", "--fail-on", "--expr", "--pattern", "--token"].includes(args[i - 1] ?? "")) ?? ".";

  const config = isDemo ? {} : loadToolConfig(process.cwd());
  const baselinePath = argValue(args, "--baseline") ?? config.baseline;
  const ignoreRules = [
    ...(config.ignoreRules ?? []),
    ...(argValue(args, "--ignore-rules")?.split(",").filter(Boolean) ?? []),
  ];
  const failOn = argValue(args, "--fail-on") ?? config.failOn;

  const report = isDemo ? buildDemoReport() : auditPath(target);

  if (isStaged && !isDemo) {
    const staged = getStagedFiles(process.cwd());
    const mergedFindings = [];
    for (const fp of staged) {
      const sub = auditPath(fp);
      mergedFindings.push(...sub.findings);
    }
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of mergedFindings) bySeverity[f.severity]++;
    report.scannedFiles = staged.length;
    report.findings = mergedFindings;
    report.totalFindings = mergedFindings.length;
    report.bySeverity = bySeverity;
  }

  if (!isDemo && report.findings.length > 0 && fs.existsSync(target)) {
    const absTarget = path.resolve(target);
    const baseDir = fs.statSync(absTarget).isDirectory() ? absTarget : path.dirname(absTarget);
    const contentMap = new Map<string, string>();
    for (const f of report.findings) {
      if (contentMap.has(f.file)) continue;
      const candidate = fs.statSync(absTarget).isFile() ? absTarget : path.join(baseDir, f.file);
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        contentMap.set(f.file, fs.readFileSync(candidate, "utf8"));
      }
    }
    const afterInline = applyInlineSuppressions(report.findings, contentMap);
    if (afterInline.suppressedCount > 0) {
      const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
      for (const f of afterInline.findings) bySeverity[f.severity]++;
      report.findings = afterInline.findings;
      report.totalFindings = afterInline.findings.length;
      report.bySeverity = bySeverity;
    }
  }

  if (saveBaselinePath) {
    saveBaseline(saveBaselinePath, report.findings);
  }

  if (baselinePath || ignoreRules.length > 0) {
    const baseline = baselinePath ? loadBaseline(baselinePath) : undefined;
    const filtered = filterFindings(report.findings, { baseline, ignoreRules });
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of filtered.findings) bySeverity[f.severity]++;
    report.findings = filtered.findings;
    report.totalFindings = filtered.findings.length;
    report.bySeverity = bySeverity;
  }

  const rendered = isSarif
    ? renderSarif(report)
    : isMarkdown
      ? renderMarkdown(report)
      : isJson
        ? JSON.stringify(report, null, 2)
        : renderTerminal(report);

  if (outputPath) {
    fs.writeFileSync(outputPath, rendered + "\n", "utf8");
  } else if (!isQuiet || report.totalFindings > 0) {
    console.log(rendered);
  }

  if (!isDemo && failOn) {
    const order = ["low", "medium", "high", "critical"];
    const threshold = order.indexOf(failOn);
    if (threshold >= 0 && report.findings.some((f) => order.indexOf(f.severity) >= threshold)) {
      process.exitCode = 1;
    }
  }
}

main();
