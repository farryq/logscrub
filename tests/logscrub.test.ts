import { describe, expect, it } from "vitest";
import { buildDemoReport } from "../src/auditor.js";
import { renderSarif } from "../src/reporter.js";

describe("logscrub", () => {
  it("catches logged auth tokens, passwords, raw req.body, process.env, sessionId & creditCard", () => {
    const rep = buildDemoReport();
    const rules = new Set(rep.findings.map((f) => f.rule));
    expect(rules.has("LOG001-AUTH-TOKEN-LOGGED")).toBe(true);
    expect(rules.has("LOG002-PASSWORD-LOGGED")).toBe(true);
    expect(rules.has("LOG003-RAW-REQUEST-LOGGED")).toBe(true);
    expect(rules.has("LOG004-ENV-DUMP-LOGGED")).toBe(true);
    expect(rules.has("LOG005-SESSION-COOKIE-LOGGED")).toBe(true);
    expect(rules.has("LOG006-PII-FINANCIAL-LOGGED")).toBe(true);
    expect(JSON.parse(renderSarif(rep)).version).toBe("2.1.0");
  });
});
