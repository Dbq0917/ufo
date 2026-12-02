import { describe, expect, test } from "vitest";
import { $URL } from "../src";

describe("$URL", () => {
  test("getters", () => {
    const inputURL =
      "https://john:doe@example.com:1080/path?query=value&v=1&v=2#hash";
    const url = new $URL(inputURL);

    expect(url.href).toEqual(inputURL);
    expect(url.toString()).toEqual(url.href);
    expect(url.toJSON()).toEqual(url.href);

    expect(url.searchParams.toString()).toEqual("query=value&v=1&v=2");
    expect(url.query).toMatchObject({ query: "value", v: ["1", "2"] });

    expect(url).toMatchObject({
      protocol: "https:",
      host: "example.com:1080",
      auth: "john:doe",
      pathname: "/path",
      hash: "#hash",
      hostname: "example.com",
      port: "1080",
      username: "john",
      password: "doe",
      hasProtocol: 6,
      isAbsolute: 6,
      search: "?query=value&v=1&v=2",
      origin: "https://example.com:1080",
      fullpath: "/path?query=value&v=1&v=2#hash",
      encodedAuth: "john:doe",
    });
  });

  test("append", () => {
    const url = new $URL(
      "https://john:doe@example.com:1080/path?query=value#hash",
    );
    const path = new $URL("/newpath?newquery=newvalue#newhash");

    url.append(path);

    expect(url.toString()).toEqual(
      "https://john:doe@example.com:1080/path/newpath?query=value&newquery=newvalue#newhash",
    );
  });

  test("preserves query encoding until changed", () => {
    const inputURL =
      "https://example.com/path?space=%20&tilde=%7E&dup=1&mid=2&dup=3";
    const url = new $URL(inputURL);

    expect(url.search).toEqual("?space=%20&tilde=%7E&dup=1&mid=2&dup=3");
    expect(url.href).toEqual(inputURL);

    url.query.space = "new value";
    delete url.query.mid;
    url.query.source = "front end";

    expect(url.search).toEqual(
      "?space=new+value&tilde=%7E&dup=1&dup=3&source=front+end",
    );
  });

  test("appends raw queries", () => {
    const url = new $URL("/path?space=%20&dup=1&mid=2&dup=3");
    const path = new $URL("/more?tilde=%7E");

    url.append(path);

    expect(url.toString()).toEqual(
      "/path/more?space=%20&dup=1&mid=2&dup=3&tilde=%7E",
    );
  });

  test("throws error if appending with another url with protocol", () => {
    const url = new $URL("https://example.com/path");
    expect(() => url.append(url)).toThrow("Cannot append a URL with protocol");
  });

  describe("constructor errors", () => {
    const tests = [
      {
        input: null,
        out: "URL input should be string received object (null)",
      },
      {
        input: 123,
        out: "URL input should be string received number (123)",
      },
      {
        input: {},
        out: "URL input should be string received object ([object Object])",
      },
    ];

    for (const t of tests) {
      test(t.input + " throw", () => {
        expect(() => new $URL(t.input as any)).toThrow(new TypeError(t.out));
      });
    }
  });
});
