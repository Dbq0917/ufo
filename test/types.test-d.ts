import { describe, expectTypeOf, test } from "vitest";
import {
  BucketKeyRegistry,
  StorageKeyRegistry,
  normalizeBucketKey,
  getQuery,
  parseQuery,
  resolveStorageKey,
} from "../src";

describe("query", () => {
  test("getQuery generic type support", () => {
    const result = getQuery<{ foo: string }>("http://foo.com/?foo=bar");
    expectTypeOf(result).toEqualTypeOf<{ foo: string }>();
  });

  test("parseQuery generic type support", () => {
    const result = parseQuery<{ foo: string }>("http://foo.com/?foo=bar");
    expectTypeOf(result).toEqualTypeOf<{ foo: string }>();
  });
});

describe("storage keys", () => {
  test("resolution returns a string key", () => {
    const registry = new StorageKeyRegistry();
    const bucketRegistry = new BucketKeyRegistry();
    expectTypeOf(
      resolveStorageKey(registry, "report.pdf", { fingerprint: "sha-a" }),
    ).toEqualTypeOf<string>();
    expectTypeOf(registry.assign("report.pdf").key).toEqualTypeOf<string>();
    expectTypeOf(
      bucketRegistry.assign("report.pdf").key,
    ).toEqualTypeOf<string>();
    expectTypeOf(normalizeBucketKey("Report.PDF")).toEqualTypeOf<string>();
  });
});
