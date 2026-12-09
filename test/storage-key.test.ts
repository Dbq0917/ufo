import { describe, expect, test } from "vitest";
import {
  InvalidStorageKeyError,
  StorageKeyRegistry,
  getStorageKey,
  isSafeStorageKey,
  normalizeStorageKey,
  resolveStorageKey,
} from "../src";

describe("normalizeStorageKey", () => {
  test.each([
    ["Reports/2026/Report.PDF", "reports/2026/report.pdf"],
    ["Reports/2026//Report.PDF", "reports/2026/report.pdf"],
    ["/Reports/2026/Report.PDF/", "reports/2026/report.pdf"],
    [String.raw`Reports\2026\Report.PDF`, "reports/2026/report.pdf"],
    ["报表.PDF", "报表.pdf"],
    [".hidden-file", ".hidden-file"],
    ["a..b.pdf", "a..b.pdf"],
    ["e\u0301.pdf", "\u00E9.pdf"],
  ])("%s -> %s", (input, expected) => {
    expect(normalizeStorageKey(input)).toBe(expected);
  });

  test("can preserve case when requested", () => {
    expect(
      normalizeStorageKey("Reports/Report.PDF", { caseInsensitive: false }),
    ).toBe("Reports/Report.PDF");
  });

  test.each([
    "../secret.pdf",
    "reports/../../secret.pdf",
    String.raw`..\windows\secret.pdf`,
    "reports/./secret.pdf",
    ".",
    "..",
    "reports/%2e%2e/secret.pdf",
    "reports/%2E%2E%2Fsecret.pdf",
    "reports/%252e%252e%252fsecret.pdf",
    "reports/%u002e%u002e%u002fsecret.pdf",
    "reports/100%/%2e%2e/secret.pdf",
    "reports/100%/%252e%252e%252fsecret.pdf",
    "reports/%c0%2fsecret.pdf",
    "reports/%c0%ae%c0%ae/secret.pdf",
    "reports/%e0%80%ae%e0%80%ae/secret.pdf",
    "reports/\uFF0E\uFF0E/secret.pdf",
    "reports/\u2024\u2024/secret.pdf",
    "reports/%EF%BC%8E%EF%BC%8E/secret.pdf",
    "reports/payload%00.pdf",
    "reports/\u0000payload.pdf",
    String.raw`C:\temp\secret.pdf`,
    "C:/temp/secret.pdf",
    "/",
    "",
  ])("blocks unsafe key %j", (input) => {
    expect(() => normalizeStorageKey(input)).toThrow(InvalidStorageKeyError);
    expect(isSafeStorageKey(input)).toBe(false);
  });
});

describe("StorageKeyRegistry", () => {
  test("never overwrites different files with the same name", () => {
    const registry = new StorageKeyRegistry();

    const first = registry.assign("报表.pdf", { fingerprint: "sha-a" });
    expect(first).toMatchObject({
      key: "报表.pdf",
      created: true,
      deduplicated: false,
      collision: false,
    });

    const second = registry.assign("报表.pdf", { fingerprint: "sha-b" });
    expect(second).toMatchObject({
      key: "报表~1.pdf",
      created: false,
      deduplicated: false,
      collision: true,
    });
    expect(second.collisionRecord).toMatchObject({
      existingKey: "报表.pdf",
      assignedKey: "报表~1.pdf",
      reason: "fingerprint-mismatch",
    });

    const third = registry.assign("报表.pdf", { fingerprint: "sha-c" });
    expect(third.key).toBe("报表~2.pdf");

    expect(registry.getCollisionRecords()).toHaveLength(2);
  });

  test("treats a missing fingerprint as a new file instead of overwriting", () => {
    const registry = new StorageKeyRegistry();
    expect(registry.assign("same.pdf").key).toBe("same.pdf");
    expect(registry.assign("same.pdf").key).toBe("same~1.pdf");
    expect(registry.getCollisionRecords()[0].reason).toBe("no-fingerprint");
  });

  test("deduplicates case and Unicode variants by fingerprint", () => {
    const registry = new StorageKeyRegistry();

    const first = registry.assign("Report.PDF", { fingerprint: "sha-a" });
    const second = registry.assign("REPORT.pdf", { fingerprint: "sha-a" });
    const unicodeFirst = registry.assign("e\u0301.PDF", {
      fingerprint: "sha-unicode",
    });
    const unicodeSecond = registry.assign("\u00C9.PDF", {
      fingerprint: "sha-unicode",
    });

    expect(first.key).toBe("report.pdf");
    expect(second.key).toBe(first.key);
    expect(second.deduplicated).toBe(true);
    expect(unicodeFirst.key).toBe("\u00E9.pdf");
    expect(unicodeSecond.key).toBe(unicodeFirst.key);
    expect(unicodeSecond.deduplicated).toBe(true);

    registry.assign("report.pdf", { fingerprint: "sha-b" });
    expect(registry.get("REPORT.PDF", { fingerprint: "sha-b" })).toBe(
      "report~1.pdf",
    );
    expect(registry.get("Report.PDF")).toBe("report.pdf");
  });

  test("collision suffixes never reuse another user's key", () => {
    const registry = new StorageKeyRegistry();
    registry.assign("report~1.pdf");

    registry.adopt("report.pdf");
    const collision = registry.assign("report.pdf", { fingerprint: "other" });
    expect(collision.key).toBe("report~2.pdf");
  });

  test("keeps legacy key spellings readable", () => {
    const registry = new StorageKeyRegistry();
    registry.assign("reports/new/Report.pdf", { fingerprint: "sha-a" });
    registry.registerLegacyKey("legacy/Report.PDF", "reports/new/report.pdf");

    expect(registry.get("LEGACY/REPORT.PDF", { fingerprint: "sha-a" })).toBe(
      "reports/new/report.pdf",
    );
    expect(registry.get("legacy/Report.PDF")).toBe("reports/new/report.pdf");
  });

  test("accepts legacy aliases before the target is adopted", () => {
    const registry = new StorageKeyRegistry({
      legacyKeys: { "old/Report.PDF": "new/report.pdf" },
    });
    registry.adopt("new/report.pdf", "sha-a");
    expect(registry.get("OLD/REPORT.PDF", { fingerprint: "sha-a" })).toBe(
      "new/report.pdf",
    );
  });

  test("writes through an alias before the target exists", () => {
    const registry = new StorageKeyRegistry({
      legacyKeys: { "old/Report.PDF": "new/report.pdf" },
    });
    const assigned = registry.assign("OLD/REPORT.PDF", {
      fingerprint: "sha-a",
    });
    expect(assigned.key).toBe("new/report.pdf");
    expect(assigned.familyKey).toBe("new/report.pdf");
    expect(registry.get("old/report.pdf")).toBe("new/report.pdf");
  });

  test("records survive a snapshot round-trip", () => {
    const registry = new StorageKeyRegistry();
    registry.assign("Report.PDF", { fingerprint: "sha-a" });
    registry.assign("report.pdf", { fingerprint: "sha-b" });
    registry.registerLegacyKey("legacy/report.pdf", "report.pdf");

    const restored = StorageKeyRegistry.fromSnapshot(registry.getSnapshot());
    expect(restored.get("legacy/report.pdf")).toBe("report.pdf");
    expect(restored.get("REPORT.PDF", { fingerprint: "sha-b" })).toBe(
      "report~1.pdf",
    );
    expect(restored.getCollisionRecords()).toEqual(
      registry.getCollisionRecords(),
    );

    expect(restored.assign("report.pdf", { fingerprint: "sha-c" }).key).toBe(
      "report~2.pdf",
    );
  });

  test("reports collision storage overhead", () => {
    const registry = new StorageKeyRegistry();
    registry.assign("报表.pdf", { fingerprint: "sha-a" });
    registry.assign("报表.pdf", { fingerprint: "sha-b" });
    const stats = registry.getStats();
    expect(stats.collisions).toBe(1);
    expect(stats.overheadRatio).toBeLessThanOrEqual(0.2);
  });
});

describe("storage key performance", () => {
  test("resolves 100k unique keys in under two seconds without extra key bytes", () => {
    const registry = new StorageKeyRegistry();
    const startedAt = performance.now();

    for (let index = 0; index < 100_000; index++) {
      registry.assign(`folder/File-${index}.PDF`, {
        fingerprint: `sha-${index}`,
      });
    }

    const elapsed = performance.now() - startedAt;
    const stats = registry.getStats();
    expect(elapsed).toBeLessThan(2000);
    expect(stats.entries).toBe(100_000);
    expect(stats.overheadRatio).toBe(0);
  });

  test("resolves 100k collisions in under two seconds", () => {
    const registry = new StorageKeyRegistry();
    const startedAt = performance.now();

    for (let index = 0; index < 100_000; index++) {
      registry.assign("same.pdf", { fingerprint: `sha-${index}` });
    }

    const elapsed = performance.now() - startedAt;
    expect(elapsed).toBeLessThan(2000);
    expect(
      new Set(registry.getSnapshot().families[0].entries.map((e) => e.key))
        .size,
    ).toBe(100_000);
  });
});

describe("convenience API", () => {
  test("resolves and reads keys", () => {
    expect(resolveStorageKey("Report.PDF", { fingerprint: "sha-a" })).toBe(
      "report.pdf",
    );
    expect(getStorageKey("REPORT.PDF", { fingerprint: "sha-a" })).toBe(
      "report.pdf",
    );

    const assigned = resolveStorageKey("report.pdf", { fingerprint: "sha-b" });
    expect(assigned).toBe("report~1.pdf");
  });
});
