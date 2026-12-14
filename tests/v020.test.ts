import { describe, expect, it } from "vitest";
import { lintLogSource } from "../src/auditor.js";

describe("logscrub v0.2.0 rules", () => {
  it("flags LOG007-STRINGIFY-FULL-REQUEST and LOG008-INFRA-SECRET-LOGGED", () => {
    const f = lintLogSource('console.log(JSON.stringify(req));\nlogger.error("DB failed", databaseUrl);\n', "app.ts");
    expect(f.some((x) => x.rule === "LOG007-STRINGIFY-FULL-REQUEST")).toBe(true);
    expect(f.some((x) => x.rule === "LOG008-INFRA-SECRET-LOGGED")).toBe(true);
  });
});
