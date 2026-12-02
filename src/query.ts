import {
  decodeQueryKey,
  decodeQueryValue,
  encodeQueryKey,
  encodeQueryValue,
} from "./encoding";

export type QueryValue =
  | string
  | number
  | undefined
  | null
  | boolean
  | Array<QueryValue>
  | Record<string, any>;

export type QueryObject = Record<string, QueryValue | QueryValue[]>;

export type ParsedQuery = Record<string, string | string[]>;

interface QueryItem {
  key: string;
  name: string;
  raw: string;
}

// const EmptyObject = /* @__PURE__ */ (() => {
//   const C = function () {};
//   C.prototype = Object.create(null);
//   return C;
// })() as unknown as { new (): any };

/**
 * Parses a query string into raw key-value items without re-encoding them.
 *
 * @group Query_utils
 */
export function parseQueryItems(parametersString = ""): QueryItem[] {
  if (parametersString[0] === "?") {
    parametersString = parametersString.slice(1);
  }

  const items: QueryItem[] = [];
  for (const parameter of parametersString.split("&")) {
    const match = parameter.match(/([^=]+)=?(.*)/);
    if (!match) {
      continue;
    }
    const key = match[1];
    const name = decodeQueryKey(key);
    if (name === "__proto__" || name === "constructor") {
      continue;
    }
    items.push({ key, name, raw: parameter });
  }
  return items;
}

/**
 * Stringifies raw query items without re-encoding them.
 *
 * @group Query_utils
 */
export function stringifyQueryItems(items: QueryItem[]): string {
  return items.map((item) => item.raw).join("&");
}

function encodeQueryItemWithKey(
  key: string,
  value: QueryValue | QueryValue[],
): string[] {
  if (typeof value === "number" || typeof value === "boolean") {
    value = String(value);
  }
  if (value === undefined) {
    return [];
  }
  if (!value) {
    return [key];
  }
  if (Array.isArray(value)) {
    return value.map((item) => `${key}=${encodeQueryValue(item)}`);
  }
  return [`${key}=${encodeQueryValue(value)}`];
}

/**
 * Updates a query string while preserving the original encoding of untouched
 * items.
 *
 * @group Query_utils
 */
export function updateQuery(
  parametersString: string,
  query: QueryObject,
): string {
  const keys = Object.keys(query);
  if (keys.length === 0) {
    return parametersString;
  }

  const items = parseQueryItems(parametersString);
  const existingKeys = new Set(items.map((item) => item.name));
  const updates = new Set(keys);
  const replacedKeys = new Set<string>();
  const output: string[] = [];

  for (const item of items) {
    if (!updates.has(item.name)) {
      output.push(item.raw);
      continue;
    }
    if (replacedKeys.has(item.name)) {
      continue;
    }
    replacedKeys.add(item.name);
    output.push(...encodeQueryItemWithKey(item.key, query[item.name]));
  }

  for (const key of keys) {
    if (existingKeys.has(key)) {
      continue;
    }
    output.push(...encodeQueryItemWithKey(encodeQueryKey(key), query[key]));
  }

  const result = output.join("&");
  return result ? (parametersString.startsWith("?") ? "?" : "") + result : "";
}

/**
 * Merges two query strings while preserving the original encoding and order of
 * items.
 *
 * @group Query_utils
 */
export function mergeQueries(
  baseParametersString: string,
  parametersString: string,
): string {
  const baseItems = parseQueryItems(baseParametersString);
  const items = parseQueryItems(parametersString);
  if (items.length === 0) {
    return baseParametersString;
  }

  const baseKeys = new Set(baseItems.map((item) => item.name));
  const replacedKeys = new Set(items.map((item) => item.name));
  const mergedKeys = new Set<string>();
  const output: string[] = [];

  for (const item of baseItems) {
    if (!replacedKeys.has(item.name)) {
      output.push(item.raw);
      continue;
    }
    if (mergedKeys.has(item.name)) {
      continue;
    }
    mergedKeys.add(item.name);
    for (const replacement of items) {
      if (replacement.name === item.name) {
        output.push(replacement.raw);
      }
    }
  }

  for (const item of items) {
    if (!baseKeys.has(item.name)) {
      output.push(item.raw);
    }
  }

  const result = output.join("&");
  return result
    ? (baseParametersString.startsWith("?") || parametersString.startsWith("?")
        ? "?"
        : "") + result
    : "";
}

/**
 * Parses and decodes a query string into an object.
 *
 * The input can be a query string with or without the leading `?`.
 *
 * @example
 *
 * ```js
 * parseQuery("?foo=bar&baz=qux");
 * // { foo: "bar", baz: "qux" }
 *
 * parseQuery("tags=javascript&tags=web&tags=dev");
 * // { tags: ["javascript", "web", "dev"] }
 * ```
 *
 * @note
 * The `__proto__` and `constructor` keys are ignored to prevent prototype pollution.
 *
 * @group Query_utils
 */
export function parseQuery<T extends ParsedQuery = ParsedQuery>(
  parametersString = "",
): T {
  // TODO: Use new EmptyObject() instead of Object.create(null) for better performance in next major version
  // https://github.com/unjs/ufo/pull/290
  const object: ParsedQuery = Object.create(null);
  if (parametersString[0] === "?") {
    parametersString = parametersString.slice(1);
  }
  for (const parameter of parametersString.split("&")) {
    const s = parameter.match(/([^=]+)=?(.*)/) || [];
    if (s.length < 2) {
      continue;
    }
    const key = decodeQueryKey(s[1]);
    if (key === "__proto__" || key === "constructor") {
      continue;
    }
    const value = decodeQueryValue(s[2] || "");
    if (object[key] === undefined) {
      object[key] = value;
    } else if (Array.isArray(object[key])) {
      (object[key] as string[]).push(value);
    } else {
      object[key] = [object[key] as string, value];
    }
  }
  return object as T;
}

/**
 * Encodes a pair of key and value into a url query string value.
 *
 * If the value is an array, it will be encoded as multiple key-value pairs with the same key.
 *
 * @example
 *
 * ```js
 * encodeQueryItem('message', 'Hello World')
 * // 'message=Hello+World'
 *
 * encodeQueryItem('tags', ['javascript', 'web', 'dev'])
 * // 'tags=javascript&tags=web&tags=dev'
 * ```
 *
 * @group Query_utils
 */
export function encodeQueryItem(
  key: string,
  value: QueryValue | QueryValue[],
): string {
  if (typeof value === "number" || typeof value === "boolean") {
    value = String(value);
  }
  if (!value) {
    return encodeQueryKey(key);
  }

  if (Array.isArray(value)) {
    return value
      .map(
        (_value: QueryValue) =>
          `${encodeQueryKey(key)}=${encodeQueryValue(_value)}`,
      )
      .join("&");
  }

  return `${encodeQueryKey(key)}=${encodeQueryValue(value)}`;
}

/**
 * Stringfies and encodes a query object into a query string.
 *
 * @example
 *
 * ```js
 * stringifyQuery({ foo: 'bar', baz: 'qux' })
 * // 'foo=bar&baz=qux'
 *
 * stringifyQuery({ foo: 'bar', baz: undefined })
 * // 'foo=bar'
 * ```
 *
 * @group Query_utils
 */
export function stringifyQuery(query: QueryObject): string {
  return Object.keys(query)
    .filter((k) => query[k] !== undefined)
    .map((k) => encodeQueryItem(k, query[k]))
    .filter(Boolean)
    .join("&");
}
