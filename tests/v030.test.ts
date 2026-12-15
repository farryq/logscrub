import { describe, expect, it } from "vitest";
import { generatePinoRedactConfig, scrubLogText } from "../src/auditor.js";

describe("logscrub v0.3.0 live log scrubbing & Pino redact config", () => {
  it("redacts Bearer tokens, JWTs, API keys, DB passwords, JSON passwords & emails", () => {
    const raw = [
      '2026-12-15 INFO Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc1234567890',
      '2026-12-15 ERROR db=postgres://admin:SuperSecret99@db.prod:5432/app user=alice@example.com',
      '{"event":"login","password":"myPassword123","apiKey":"sk-proj-abcdef12345678901234"}',
    ].join("\n");

    const { scrubbed, redactions } = scrubLogText(raw);
    expect(redactions).toBeGreaterThanOrEqual(5);
    expect(scrubbed).not.toContain("SuperSecret99");
    expect(scrubbed).not.toContain("myPassword123");
    expect(scrubbed).not.toContain("sk-proj-abcdef12345678901234");
    expect(scrubbed).not.toContain("alice@example.com");
    expect(scrubbed).toContain("[REDACTED_PASS]");
    expect(scrubbed).toContain("[REDACTED_EMAIL]");
  });

  it("generates valid JSON Pino redact config", () => {
    const parsed = JSON.parse(generatePinoRedactConfig()) as { redact: { paths: string[]; censor: string } };
    expect(parsed.redact.censor).toBe("[REDACTED]");
    expect(parsed.redact.paths).toContain("req.headers.authorization");
  });
});
