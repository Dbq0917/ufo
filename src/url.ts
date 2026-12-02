import { parseURL, parseAuth, parseHost } from "./parse";
import {
  QueryObject,
  QueryValue,
  parseQuery,
  stringifyQuery,
  updateQuery,
  mergeQueries,
} from "./query";
import { withoutLeadingSlash, withTrailingSlash } from "./utils";
import {
  encodeHash,
  encodePath,
  decodePath,
  decode,
  encodeHost,
} from "./encoding";

/**
 * @deprecated use native URL with `new URL(input)` or `ufo.parseURL(input)`
 */
export class $URL implements URL {
  protocol: string;
  host: string;
  auth: string;
  pathname: string;
  hash: string;
  private _query: QueryObject = {};
  private _search = "";
  private _querySnapshot: QueryObject = {};

  constructor(input = "") {
    if (typeof input !== "string") {
      throw new TypeError(
        `URL input should be string received ${typeof input} (${input})`,
      );
    }

    const parsed = parseURL(input);

    this.protocol = decode(parsed.protocol);
    this.host = decode(parsed.host);
    this.auth = decode(parsed.auth);
    this.pathname = decodePath(parsed.pathname);
    this._search = parsed.search;
    this._query = parseQuery(parsed.search);
    this._querySnapshot = cloneQuery(this._query);
    this.hash = decode(parsed.hash);
  }

  get query(): QueryObject {
    return this._query;
  }

  set query(query: QueryObject) {
    this._query = query;
    const search = stringifyQuery(query);
    this._search = search.length > 0 ? "?" + search : "";
    this._querySnapshot = cloneQuery(query);
  }

  get hostname(): string {
    return parseHost(this.host).hostname;
  }

  get port(): string {
    return parseHost(this.host).port || "";
  }

  get username(): string {
    return parseAuth(this.auth).username;
  }

  get password(): string {
    return parseAuth(this.auth).password || "";
  }

  get hasProtocol() {
    return this.protocol.length;
  }

  get isAbsolute() {
    return this.hasProtocol || this.pathname[0] === "/";
  }

  get search(): string {
    const updates = diffQuery(this._querySnapshot, this._query);
    if (updates) {
      this._search = updateQuery(this._search, updates);
      this._querySnapshot = cloneQuery(this._query);
    }
    return this._search;
  }

  set search(search: string) {
    this._search = search;
    this._query = parseQuery(search);
    this._querySnapshot = cloneQuery(this._query);
  }

  get searchParams(): URLSearchParams {
    const p = new URLSearchParams();
    for (const name in this.query) {
      const value = this.query[name];
      if (Array.isArray(value)) {
        for (const v of value) {
          p.append(name, v);
        }
      } else {
        p.append(
          name,
          typeof value === "string" ? value : JSON.stringify(value),
        );
      }
    }
    return p;
  }

  get origin(): string {
    return (this.protocol ? this.protocol + "//" : "") + encodeHost(this.host);
  }

  get fullpath(): string {
    return encodePath(this.pathname) + this.search + encodeHash(this.hash);
  }

  get encodedAuth(): string {
    if (!this.auth) {
      return "";
    }
    const { username, password } = parseAuth(this.auth);
    return (
      encodeURIComponent(username) +
      (password ? ":" + encodeURIComponent(password) : "")
    );
  }

  get href(): string {
    const auth = this.encodedAuth;
    const originWithAuth =
      (this.protocol ? this.protocol + "//" : "") +
      (auth ? auth + "@" : "") +
      encodeHost(this.host);
    return this.hasProtocol && this.isAbsolute
      ? originWithAuth + this.fullpath
      : this.fullpath;
  }

  append(url: $URL) {
    if (url.hasProtocol) {
      throw new Error("Cannot append a URL with protocol");
    }

    const search = this.search;
    const appendedSearch = url.search;
    Object.assign(this.query, url.query);
    this._search = mergeQueries(search, appendedSearch);
    this._querySnapshot = cloneQuery(this.query);

    if (url.pathname) {
      this.pathname =
        withTrailingSlash(this.pathname) + withoutLeadingSlash(url.pathname);
    }

    if (url.hash) {
      this.hash = url.hash;
    }
  }

  toJSON(): string {
    return this.href;
  }

  toString(): string {
    return this.href;
  }
}

/**
 * @deprecated use native URL with `new URL(input)` or `ufo.parseURL(input)`
 */
export function createURL(input: string): $URL {
  return new $URL(input);
}

function cloneQuery(query: QueryObject): QueryObject {
  const cloned: QueryObject = {};
  for (const key of Object.keys(query)) {
    cloned[key] = cloneQueryValue(query[key]);
  }
  return cloned;
}

function cloneQueryValue(
  value: QueryValue | QueryValue[],
): QueryValue | QueryValue[] {
  if (Array.isArray(value)) {
    return value.map((item) => cloneQueryValue(item));
  }
  if (value && typeof value === "object") {
    const cloned: Record<string, QueryValue | QueryValue[]> = {};
    for (const key of Object.keys(value)) {
      cloned[key] = cloneQueryValue(value[key]);
    }
    return cloned;
  }
  return value;
}

function queryValueEqual(
  a: QueryValue | QueryValue[],
  b: QueryValue | QueryValue[],
): boolean {
  if (a === b) {
    return true;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    return (
      Array.isArray(a) &&
      Array.isArray(b) &&
      a.length === b.length &&
      a.every((item, index) => queryValueEqual(item, b[index]))
    );
  }
  if (a && b && typeof a === "object" && typeof b === "object") {
    const aKeys = Object.keys(a);
    const bKeys = Object.keys(b);
    return (
      aKeys.length === bKeys.length &&
      aKeys.every(
        (key) =>
          Object.prototype.hasOwnProperty.call(b, key) &&
          queryValueEqual(a[key], b[key]),
      )
    );
  }
  return false;
}

function diffQuery(
  previous: QueryObject,
  current: QueryObject,
): QueryObject | undefined {
  const updates: QueryObject = {};
  let changed = false;

  for (const key of Object.keys(current)) {
    if (
      !Object.prototype.hasOwnProperty.call(previous, key) ||
      !queryValueEqual(previous[key], current[key])
    ) {
      updates[key] = current[key];
      changed = true;
    }
  }

  for (const key of Object.keys(previous)) {
    if (!Object.prototype.hasOwnProperty.call(current, key)) {
      updates[key] = undefined;
      changed = true;
    }
  }

  return changed ? updates : undefined;
}
