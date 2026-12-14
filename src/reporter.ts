import type { AuditReport, Finding, Severity } from "./auditor.js";

const SEV_ICON: Record<Severity, string> = {
  critical: "[CRIT]",
  high: "[HIGH]",
  medium: "[MED ]",
  low: "[LOW ]",
};

export function renderTerminal(report: AuditReport): string {
  const lines = [
    `logscrub — ${report.scannedFiles} file(s), ${report.totalFindings} finding(s)`,
    `  critical=${report.bySeverity.critical}  high=${report.bySeverity.high}  medium=${report.bySeverity.medium}  low=${report.bySeverity.low}`,
    "",
  ];
  if (report.findings.length === 0) {
    lines.push("OK: No issues found.");
    return lines.join("\n");
  }
  for (const f of report.findings) {
    lines.push(`${SEV_ICON[f.severity]} ${f.rule}  ${f.file}:${f.line}`);
    lines.push(`       ${f.message}`);
    lines.push(`       Fix: ${f.fix}`);
  }
  return lines.join("\n");
}

export function renderSarif(report: AuditReport): string {
  const levelMap: Record<Severity, "error" | "warning" | "note"> = {
    critical: "error",
    high: "error",
    medium: "warning",
    low: "note",
  };
  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "logscrub",
              version: "0.1.0",
              informationUri: "https://github.com/farryq/logscrub",
            },
          },
          results: report.findings.map((f: Finding) => ({
            ruleId: f.rule,
            level: levelMap[f.severity],
            message: { text: `${f.message} Fix: ${f.fix}` },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: f.file },
                  region: { startLine: Math.max(1, f.line) },
                },
              },
            ],
          })),
        },
      ],
    },
    null,
    2
  );
}

export function renderMarkdown(report: AuditReport): string {
  const header = [
    `### logscrub Audit Summary`,
    `- **Files scanned**: ${report.scannedFiles}`,
    `- **Findings**: ${report.totalFindings} (critical: ${report.bySeverity.critical}, high: ${report.bySeverity.high}, medium: ${report.bySeverity.medium}, low: ${report.bySeverity.low})`,
    "",
  ];
  if (report.findings.length === 0) {
    header.push("✅ No issues found.");
    return header.join("\n");
  }
  header.push("| Severity | Rule | Location | Message |");
  header.push("| :--- | :--- | :--- | :--- |");
  for (const f of report.findings) {
    header.push(`| **${f.severity.toUpperCase()}** | \`${f.rule}\` | \`${f.file}:${f.line}\` | ${f.message.replace(/\|/g, "\\|")} |`);
  }
  return header.join("\n");
}
