// eslint-disable-next-line no-control-regex
const CONTROL_CHARACTER_RE = /[\u0000-\u001F\u007F]/;
const ENCODED_CONTROL_CHARACTER_RE =
  /%(?:0[0-9A-F]|1[0-9A-F]|7F)|%u00(?:0[0-9A-F]|1[0-9A-F]|7F)/i;
const ENCODED_TRAVERSAL_RE =
  /%u002e|%u002f|%u005c|%(?:c0|c1)%(?:2e|2f|5c|9c|ae|af)|%e0%80%(?:2e|2f|5c|ae|af)|%f0%80%80%(?:2e|2f|5c|ae|af)/i;
const PERCENT_RUN_RE = /(?:%[0-9A-F]{2})+/gi;
const LOOKALIKE_SEPARATOR_RE = /[\u2044\u2215\u29F8\uFF0F\uFF3C\\]/g;
const LOOKALIKE_DOT_RE = /[\u2024\uFE52\uFF0E]/g;
const SIMPLE_KEY_RE = /^[\u0020-\u007E]+$/;
const TRAVERSAL_SEGMENT_RE = /(?:^|\/)\.{1,2}(?:\/|$)/;
const DRIVE_PATH_RE = /^[a-z]:/i;
const FINGERPRINT_SEPARATOR = "~";
const MAX_DECODE_DEPTH = 4;

const textEncoder = new TextEncoder();

/**
 * Error thrown when a storage key can escape its bucket prefix or cannot be
 * represented consistently across platforms.
 *
 * @group storage_key_utils
 */
export class InvalidStorageKeyError extends Error {
  readonly code = "ERR_INVALID_STORAGE_KEY";
  readonly reason:
    | "empty-key"
    | "control-character"
    | "path-traversal"
    | "absolute-path"
    | "key-too-long";
  readonly key: string;

  constructor(key: string, reason: InvalidStorageKeyError["reason"]) {
    super(`Invalid storage key (${reason}): ${JSON.stringify(key)}`);
    this.name = "InvalidStorageKeyError";
    this.key = key;
    this.reason = reason;
  }
}

export interface NormalizeStorageKeyOptions {
  /**
   * Lowercase the canonical key so files are stored once across
   * case-insensitive (Windows) and case-sensitive (Linux) file systems.
   *
   * @default true
   */
  caseInsensitive?: boolean;
  /**
   * Maximum length of the canonical key in UTF-8 bytes.
   */
  maxKeyLength?: number;
}

export type StorageKeyFingerprint = string | number | bigint;

export interface AssignStorageKeyOptions {
  /**
   * A stable, collision-resistant identity for the file contents (for example
   * a SHA-256 digest). Supplying this lets equal files share one key while
   * different files with the same name are safely separated.
   */
  fingerprint?: StorageKeyFingerprint;
}

export interface LookupStorageKeyOptions {
  fingerprint?: StorageKeyFingerprint;
}

export interface StorageKeyEntry {
  /** The key that should be used by the bucket. */
  key: string;
  /** The case-folded, normalized key requested by the caller. */
  normalizedKey: string;
  /** The original spelling supplied by the caller. */
  requestedKey: string;
  /** The canonical key of the family this entry belongs to. */
  familyKey: string;
  fingerprint?: string;
  /** True when the entry was allocated with a `~N` suffix. */
  collision: boolean;
}

export interface StorageKeyAssignment extends StorageKeyEntry {
  /** Whether this call allocated a new key. */
  created: boolean;
  /** Whether an existing key was reused because the fingerprint matched. */
  deduplicated: boolean;
  /** Present when the new key had to be moved out of the way of another file. */
  collisionRecord?: StorageKeyCollision;
}

export interface StorageKeyCollision {
  requestedKey: string;
  normalizedKey: string;
  familyKey: string;
  existingKey: string;
  assignedKey: string;
  fingerprint?: string;
  reason: "fingerprint-mismatch" | "no-fingerprint";
  sequence: number;
}

export interface StorageKeyStats {
  families: number;
  entries: number;
  collisions: number;
  keyBytes: number;
  normalizedKeyBytes: number;
  /** Extra bytes used by collision suffixes, relative to canonical keys. */
  overheadRatio: number;
}

export interface StorageKeySnapshot {
  version: 1;
  options: NormalizeStorageKeyOptions;
  families: Array<{
    normalizedKey: string;
    nextSequence: number;
    entries: Array<{
      key: string;
      requestedKey: string;
      fingerprint?: string;
      collision: boolean;
    }>;
  }>;
  aliases: Array<[string, string]>;
  collisions: StorageKeyCollision[];
}

export interface StorageKeyRegistryOptions extends NormalizeStorageKeyOptions {
  /**
   * Called synchronously whenever a collision is resolved. The record is also
   * available from `getCollisionRecords()` and is persisted in snapshots.
   */
  onCollision?: (record: StorageKeyCollision) => void;
  /**
   * Aliases from old key spellings to current keys. They are normalized before
   * being registered and do not create new bucket keys.
   */
  legacyKeys?: Record<string, string> | Map<string, string>;
}

interface KeyFamily {
  normalizedKey: string;
  baseKey?: string;
  entries: KeyEntry[];
  byFingerprint: Map<string, KeyEntry>;
  nextSequence: number;
}

interface KeyEntry {
  key: string;
  requestedKey: string;
  fingerprint?: string;
  collision: boolean;
  family: KeyFamily;
}

function hasControlCharacter(value: string) {
  return (
    CONTROL_CHARACTER_RE.test(value) || ENCODED_CONTROL_CHARACTER_RE.test(value)
  );
}

function decodeForInspection(input: string): string {
  if (!input.includes("%")) {
    return input;
  }
  let value = input;
  for (let index = 0; index < MAX_DECODE_DEPTH; index++) {
    let changed = false;
    const decoded = value.replace(PERCENT_RUN_RE, (run) => {
      try {
        const result = decodeURIComponent(run);
        if (result !== run) {
          changed = true;
          return result;
        }
      } catch {
        // Keep malformed runs intact; they cannot be decoded by the backend
        // either, while valid runs elsewhere in the key are still inspected.
      }
      return run;
    });
    if (!changed) {
      break;
    }
    value = decoded;
  }
  return value;
}

function isDotSegment(segment: string) {
  return segment === "." || segment === "..";
}

/**
 * Normalizes an object-storage key.
 *
 * The canonical key:
 * - rejects absolute/traversal paths, NULs and control characters;
 * - treats `/` and `\` as the same separator;
 * - collapses duplicate, leading and trailing separators;
 * - uses Unicode NFC;
 * - is lowercased by default so Windows and Linux agree on one key.
 *
 * Percent-encoded traversal (`%2e%2e%2f`, including nested encodings) and
 * lookalike separators are rejected as well.
 *
 * @example
 * ```js
 * normalizeStorageKey("Reports/2026/Report.PDF");
 * // "reports/2026/report.pdf"
 *
 * normalizeStorageKey("../secret.pdf");
 * // throws InvalidStorageKeyError
 * ```
 *
 * @group storage_key_utils
 */
export function normalizeStorageKey(
  input: string,
  options: NormalizeStorageKeyOptions = {},
): string {
  if (typeof input !== "string") {
    throw new TypeError(
      `Storage key should be a string received ${typeof input} (${input})`,
    );
  }

  const caseInsensitive = options.caseInsensitive !== false;

  if (
    SIMPLE_KEY_RE.test(input) &&
    !input.includes("%") &&
    !input.includes("\\") &&
    !input.includes("//") &&
    !input.startsWith("/") &&
    !input.endsWith("/") &&
    !DRIVE_PATH_RE.test(input) &&
    !TRAVERSAL_SEGMENT_RE.test(input)
  ) {
    const key = caseInsensitive ? input.toLowerCase() : input;
    if (
      options.maxKeyLength !== undefined &&
      textEncoder.encode(key).length > options.maxKeyLength
    ) {
      throw new InvalidStorageKeyError(input, "key-too-long");
    }
    return key;
  }

  if (hasControlCharacter(input)) {
    throw new InvalidStorageKeyError(input, "control-character");
  }

  if (ENCODED_TRAVERSAL_RE.test(input)) {
    throw new InvalidStorageKeyError(input, "path-traversal");
  }

  const inspected = decodeForInspection(input)
    .normalize("NFKC")
    .replace(LOOKALIKE_SEPARATOR_RE, "/")
    .replace(LOOKALIKE_DOT_RE, ".");

  if (hasControlCharacter(inspected)) {
    throw new InvalidStorageKeyError(input, "control-character");
  }

  const inspectedSegments = inspected.split("/");
  if (inspectedSegments.some((segment) => isDotSegment(segment))) {
    throw new InvalidStorageKeyError(input, "path-traversal");
  }

  if (DRIVE_PATH_RE.test(inspectedSegments[0] || "")) {
    throw new InvalidStorageKeyError(input, "absolute-path");
  }

  let key = input
    .replace(LOOKALIKE_SEPARATOR_RE, "/")
    .replace(/\/{2,}/g, "/")
    .replace(/^\/+|\/+$/g, "");

  if (!key) {
    throw new InvalidStorageKeyError(input, "empty-key");
  }

  key = key.normalize("NFC");
  if (caseInsensitive) {
    key = key.toLowerCase().normalize("NFC");
  }

  if (
    options.maxKeyLength !== undefined &&
    textEncoder.encode(key).length > options.maxKeyLength
  ) {
    throw new InvalidStorageKeyError(input, "key-too-long");
  }

  return key;
}

/**
 * Checks whether a key can be normalized without being rejected.
 *
 * @group storage_key_utils
 */
export function isSafeStorageKey(
  input: string,
  options?: NormalizeStorageKeyOptions,
): boolean {
  try {
    normalizeStorageKey(input, options);
    return true;
  } catch {
    return false;
  }
}

function withCollisionSuffix(key: string, sequence: number): string {
  const slashIndex = key.lastIndexOf("/");
  const slash = slashIndex === -1 ? "" : key.slice(0, slashIndex + 1);
  const filename = key.slice(slashIndex + 1);
  const dotIndex = filename.lastIndexOf(".");
  const hasExtension = dotIndex > 0;
  const basename = hasExtension ? filename.slice(0, dotIndex) : filename;
  const extension = hasExtension ? filename.slice(dotIndex) : "";
  return `${slash}${basename}${FINGERPRINT_SEPARATOR}${sequence}${extension}`;
}

function toStringFingerprint(
  fingerprint: StorageKeyFingerprint | undefined,
): string | undefined {
  return fingerprint === undefined ? undefined : String(fingerprint);
}

/**
 * An in-memory, persistent-capable registry that guarantees one bucket key per
 * distinct file.
 *
 * Equal fingerprints under the same normalized name reuse one key. Different
 * fingerprints receive a short `~1`, `~2`, ... suffix and a collision record.
 * Calls without a fingerprint are always treated as new files, so a later
 * upload can never silently overwrite an earlier one.
 *
 * @example
 * ```js
 * const keys = new StorageKeyRegistry();
 *
 * keys.assign("报表.pdf", { fingerprint: "sha256:a" }).key;
 * // "报表.pdf"
 *
 * keys.assign("报表.pdf", { fingerprint: "sha256:b" }).key;
 * // "报表~1.pdf"
 *
 * keys.get("REPORT.PDF", { fingerprint: "sha256:a" });
 * // still resolves the old spelling for reads
 * ```
 *
 * @group storage_key_utils
 */
export class StorageKeyRegistry {
  private readonly normalizeOptions: NormalizeStorageKeyOptions;
  private readonly onCollision?: (record: StorageKeyCollision) => void;
  private readonly families = new Map<string, KeyFamily>();
  private readonly entriesByKey = new Map<string, KeyEntry>();
  private readonly aliases = new Map<string, string>();
  private readonly collisionRecords: StorageKeyCollision[] = [];

  constructor(options: StorageKeyRegistryOptions = {}) {
    this.normalizeOptions = {
      caseInsensitive: options.caseInsensitive,
      maxKeyLength: options.maxKeyLength,
    };
    this.onCollision = options.onCollision;

    if (options.legacyKeys) {
      const legacyKeys =
        options.legacyKeys instanceof Map
          ? options.legacyKeys
          : Object.entries(options.legacyKeys);
      for (const [legacyKey, currentKey] of legacyKeys) {
        this.registerLegacyKey(legacyKey, currentKey, true);
      }
    }
  }

  /**
   * Normalizes a key using this registry's options.
   */
  normalize(input: string): string {
    return normalizeStorageKey(input, this.normalizeOptions);
  }

  /**
   * Allocates a unique key for a new file.
   */
  assign(
    input: string,
    options: AssignStorageKeyOptions = {},
  ): StorageKeyAssignment {
    const requestedKey = input;
    const requestedNormalizedKey = this.normalize(input);
    const fingerprint = toStringFingerprint(options.fingerprint);

    let allocationKey = requestedNormalizedKey;
    let family = this.families.get(allocationKey);
    if (!family) {
      const aliasTarget = this.aliases.get(requestedNormalizedKey);
      if (aliasTarget) {
        const aliasEntry = this.entriesByKey.get(aliasTarget);
        family = aliasEntry?.family;
        allocationKey = aliasEntry?.family.normalizedKey || aliasTarget;
      }
    }

    if (family) {
      if (fingerprint !== undefined) {
        const existing = family.byFingerprint.get(fingerprint);
        if (existing) {
          return this.assignment(existing, requestedKey, true, false);
        }
      }

      const { entry, record } = this.allocateCollision(
        family,
        requestedKey,
        requestedNormalizedKey,
        fingerprint,
      );
      return this.collisionAssignment(entry, requestedKey, record);
    }

    if (this.entriesByKey.has(allocationKey)) {
      family = {
        normalizedKey: allocationKey,
        baseKey: this.entriesByKey.get(allocationKey)?.key,
        entries: [],
        byFingerprint: new Map(),
        nextSequence: 0,
      };
      this.families.set(allocationKey, family);
      const { entry, record } = this.allocateCollision(
        family,
        requestedKey,
        requestedNormalizedKey,
        fingerprint,
        this.entriesByKey.get(allocationKey),
      );
      return this.collisionAssignment(entry, requestedKey, record);
    }

    const entry = this.createEntry(allocationKey, allocationKey, {
      requestedKey,
      fingerprint,
      collision: false,
    });
    return this.assignment(entry, requestedKey, false, true);
  }

  /**
   * Reads an existing key without allocating a new one. Old case spellings and
   * registered legacy aliases are resolved here.
   */
  lookup(
    input: string,
    options: LookupStorageKeyOptions = {},
  ): StorageKeyEntry | undefined {
    const requestedKey = input;
    const normalizedKey = this.normalize(input);
    const fingerprint = toStringFingerprint(options.fingerprint);

    const aliasTarget = this.aliases.get(normalizedKey);
    const exactEntry = aliasTarget
      ? this.entriesByKey.get(aliasTarget)
      : this.entriesByKey.get(normalizedKey);
    const family = this.families.get(normalizedKey);

    let entry: KeyEntry | undefined;
    if (fingerprint === undefined) {
      entry = exactEntry || family?.entries[0];
    } else {
      if (exactEntry?.fingerprint === fingerprint) {
        entry = exactEntry;
      }
      if (!entry) {
        const lookupFamily =
          family ?? (aliasTarget ? exactEntry?.family : undefined);
        entry = lookupFamily?.byFingerprint.get(fingerprint);
      }
    }

    if (!entry) {
      return undefined;
    }

    if (fingerprint !== undefined && entry.fingerprint !== fingerprint) {
      return undefined;
    }

    return this.entryDetails(entry, requestedKey, normalizedKey, fingerprint);
  }

  /**
   * Reads an existing key and returns its bucket key, if found.
   */
  get(input: string, options?: LookupStorageKeyOptions): string | undefined {
    return this.lookup(input, options)?.key;
  }

  /**
   * Checks whether a readable key exists.
   */
  has(input: string, options?: LookupStorageKeyOptions): boolean {
    return this.lookup(input, options) !== undefined;
  }

  /**
   * Registers an already existing bucket key without adding a suffix.
   */
  adopt(input: string, fingerprint?: StorageKeyFingerprint): StorageKeyEntry {
    const normalizedKey = this.normalize(input);
    const normalizedFingerprint = toStringFingerprint(fingerprint);
    const existing = this.entriesByKey.get(normalizedKey);

    if (existing) {
      if (
        normalizedFingerprint !== undefined &&
        existing.fingerprint !== normalizedFingerprint
      ) {
        throw new Error(
          `Cannot adopt ${JSON.stringify(input)}: key already belongs to another file`,
        );
      }
      return this.entryDetails(
        existing,
        input,
        normalizedKey,
        normalizedFingerprint,
      );
    }

    const family = this.families.get(normalizedKey);
    if (family) {
      if (
        normalizedFingerprint !== undefined &&
        family.byFingerprint.has(normalizedFingerprint)
      ) {
        return this.entryDetails(
          family.byFingerprint.get(normalizedFingerprint)!,
          input,
          normalizedKey,
          normalizedFingerprint,
        );
      }
      throw new Error(
        `Cannot adopt ${JSON.stringify(input)}: the name is already in use`,
      );
    }

    const entry = this.createEntry(normalizedKey, normalizedKey, {
      requestedKey: input,
      fingerprint: normalizedFingerprint,
      collision: false,
    });
    return this.entryDetails(
      entry,
      input,
      normalizedKey,
      normalizedFingerprint,
    );
  }

  /**
   * Maps an old key spelling to a current assigned key. The old spelling
   * remains readable through both `lookup` and `get`.
   */
  registerLegacyKey(
    legacyKey: string,
    currentKey: string,
    allowMissingTarget = false,
  ): string {
    const normalizedLegacyKey = this.normalize(legacyKey);
    let target =
      this.entriesByKey.get(currentKey) ||
      this.families.get(this.normalize(currentKey))?.entries[0];

    if (!target) {
      const aliasTarget = this.aliases.get(this.normalize(currentKey));
      target = aliasTarget ? this.entriesByKey.get(aliasTarget) : undefined;
    }

    if (!target) {
      if (allowMissingTarget) {
        const targetKey = this.normalize(currentKey);
        const currentAlias = this.aliases.get(normalizedLegacyKey);
        if (currentAlias && currentAlias !== targetKey) {
          throw new Error(
            `Legacy key ${JSON.stringify(
              legacyKey,
            )} already resolves to ${JSON.stringify(currentAlias)}`,
          );
        }
        this.aliases.set(normalizedLegacyKey, targetKey);
        return targetKey;
      }
      throw new Error(
        `Cannot register legacy key ${JSON.stringify(
          legacyKey,
        )}: target ${JSON.stringify(currentKey)} does not exist`,
      );
    }

    const currentAlias = this.aliases.get(normalizedLegacyKey);
    if (currentAlias && currentAlias !== target.key) {
      throw new Error(
        `Legacy key ${JSON.stringify(
          legacyKey,
        )} already resolves to ${JSON.stringify(currentAlias)}`,
      );
    }

    this.aliases.set(normalizedLegacyKey, target.key);
    return target.key;
  }

  getCollisionRecords(): StorageKeyCollision[] {
    return this.collisionRecords.map((record) => ({ ...record }));
  }

  getStats(): StorageKeyStats {
    let keyBytes = 0;
    let normalizedKeyBytes = 0;
    for (const family of this.families.values()) {
      const normalizedBytes = textEncoder.encode(family.normalizedKey).length;
      for (const entry of family.entries) {
        keyBytes += textEncoder.encode(entry.key).length;
        normalizedKeyBytes += normalizedBytes;
      }
    }
    return {
      families: this.families.size,
      entries: this.entriesByKey.size,
      collisions: this.collisionRecords.length,
      keyBytes,
      normalizedKeyBytes,
      overheadRatio:
        normalizedKeyBytes === 0
          ? 0
          : Math.max(0, (keyBytes - normalizedKeyBytes) / normalizedKeyBytes),
    };
  }

  getSnapshot(): StorageKeySnapshot {
    return {
      version: 1,
      options: { ...this.normalizeOptions },
      families: [...this.families.values()].map((family) => ({
        normalizedKey: family.normalizedKey,
        nextSequence: family.nextSequence,
        entries: family.entries.map((entry) => ({
          key: entry.key,
          requestedKey: entry.requestedKey,
          fingerprint: entry.fingerprint,
          collision: entry.collision,
        })),
      })),
      aliases: [...this.aliases],
      collisions: this.getCollisionRecords(),
    };
  }

  static fromSnapshot(
    snapshot: StorageKeySnapshot,
    options?: Omit<StorageKeyRegistryOptions, "legacyKeys">,
  ): StorageKeyRegistry {
    if (snapshot.version !== 1) {
      throw new Error(`Unsupported storage key snapshot version`);
    }
    const registry = new StorageKeyRegistry({
      ...snapshot.options,
      ...options,
    });

    for (const familySnapshot of snapshot.families) {
      const family: KeyFamily = {
        normalizedKey: familySnapshot.normalizedKey,
        baseKey: familySnapshot.entries.find((entry) => !entry.collision)?.key,
        entries: [],
        byFingerprint: new Map(),
        nextSequence: familySnapshot.nextSequence,
      };
      registry.families.set(family.normalizedKey, family);
      for (const entrySnapshot of familySnapshot.entries) {
        const entry: KeyEntry = {
          key: entrySnapshot.key,
          requestedKey: entrySnapshot.requestedKey,
          fingerprint: entrySnapshot.fingerprint,
          collision: entrySnapshot.collision,
          family,
        };
        family.entries.push(entry);
        registry.entriesByKey.set(entry.key, entry);
        if (entry.fingerprint !== undefined) {
          family.byFingerprint.set(entry.fingerprint, entry);
        }
      }
    }

    for (const [alias, key] of snapshot.aliases) {
      registry.aliases.set(alias, key);
    }
    registry.collisionRecords.push(
      ...snapshot.collisions.map((record) => ({ ...record })),
    );
    return registry;
  }

  private createEntry(
    key: string,
    normalizedKey: string,
    details: Pick<KeyEntry, "requestedKey" | "fingerprint" | "collision">,
  ): KeyEntry {
    let family = this.families.get(normalizedKey);
    if (!family) {
      family = {
        normalizedKey,
        baseKey: normalizedKey,
        entries: [],
        byFingerprint: new Map(),
        nextSequence: 0,
      };
      this.families.set(normalizedKey, family);
    }
    const entry: KeyEntry = {
      key,
      requestedKey: details.requestedKey,
      fingerprint: details.fingerprint,
      collision: details.collision,
      family,
    };
    family.entries.push(entry);
    family.baseKey ||= entry.key;
    this.entriesByKey.set(entry.key, entry);
    if (entry.fingerprint !== undefined) {
      family.byFingerprint.set(entry.fingerprint, entry);
    }
    return entry;
  }

  private allocateCollision(
    family: KeyFamily,
    requestedKey: string,
    normalizedKey: string,
    fingerprint: string | undefined,
    occupiedEntry?: KeyEntry,
  ): { entry: KeyEntry; record: StorageKeyCollision } {
    let sequence = family.nextSequence;
    let key: string;
    while (true) {
      sequence++;
      key = withCollisionSuffix(family.normalizedKey, sequence);
      if (
        !this.entriesByKey.has(key) &&
        !this.families.has(key) &&
        !this.aliases.has(key)
      ) {
        break;
      }
    }
    family.nextSequence = sequence;

    const existingKey =
      occupiedEntry?.key || family.baseKey || family.normalizedKey;
    const entry = this.createEntry(key, family.normalizedKey, {
      requestedKey,
      fingerprint,
      collision: true,
    });

    const record: StorageKeyCollision = {
      requestedKey,
      normalizedKey,
      familyKey: family.normalizedKey,
      existingKey,
      assignedKey: key,
      fingerprint,
      reason:
        fingerprint === undefined ? "no-fingerprint" : "fingerprint-mismatch",
      sequence,
    };
    this.collisionRecords.push(record);
    this.onCollision?.(record);

    return { entry, record };
  }

  private assignment(
    entry: KeyEntry,
    requestedKey: string,
    deduplicated: boolean,
    created: boolean,
  ): StorageKeyAssignment {
    return {
      ...this.entryDetails(entry, requestedKey, entry.family.normalizedKey),
      created,
      deduplicated,
    };
  }

  private collisionAssignment(
    entry: KeyEntry,
    requestedKey: string,
    record: StorageKeyCollision,
  ): StorageKeyAssignment {
    return {
      ...this.assignment(entry, requestedKey, false, false),
      collisionRecord: record,
    };
  }

  private entryDetails(
    entry: KeyEntry,
    requestedKey: string,
    normalizedKey: string,
    fingerprint = entry.fingerprint,
  ): StorageKeyEntry {
    return {
      key: entry.key,
      normalizedKey,
      requestedKey,
      familyKey: entry.family.normalizedKey,
      fingerprint,
      collision: entry.collision,
    };
  }
}

let defaultStorageKeyRegistry: StorageKeyRegistry | undefined;

function getDefaultStorageKeyRegistry() {
  defaultStorageKeyRegistry ||= new StorageKeyRegistry();
  return defaultStorageKeyRegistry;
}

/**
 * Clears the registry used by the convenience `resolveStorageKey` overload.
 */
export function resetDefaultStorageKeyRegistry() {
  defaultStorageKeyRegistry = undefined;
}

export function assignStorageKey(
  registry: StorageKeyRegistry,
  key: string,
  options?: AssignStorageKeyOptions,
): StorageKeyAssignment;
export function assignStorageKey(
  key: string,
  options?: AssignStorageKeyOptions & { registry?: StorageKeyRegistry },
): StorageKeyAssignment;
export function assignStorageKey(
  registryOrKey: StorageKeyRegistry | string,
  options?:
    | (AssignStorageKeyOptions & { registry?: StorageKeyRegistry })
    | string,
  maybeOptions?: AssignStorageKeyOptions,
): StorageKeyAssignment {
  if (typeof registryOrKey === "string") {
    const assignOptions = options as
      | (AssignStorageKeyOptions & { registry?: StorageKeyRegistry })
      | undefined;
    return (assignOptions?.registry || getDefaultStorageKeyRegistry()).assign(
      registryOrKey,
      assignOptions,
    );
  }
  return registryOrKey.assign(options as string, maybeOptions);
}

/**
 * Allocates a unique key and returns only the key string.
 */
export function resolveStorageKey(
  registry: StorageKeyRegistry,
  key: string,
  options?: AssignStorageKeyOptions,
): string;
export function resolveStorageKey(
  key: string,
  options?: AssignStorageKeyOptions & { registry?: StorageKeyRegistry },
): string;
export function resolveStorageKey(
  registryOrKey: StorageKeyRegistry | string,
  options?:
    | (AssignStorageKeyOptions & { registry?: StorageKeyRegistry })
    | string,
  maybeOptions?: AssignStorageKeyOptions,
): string {
  return (
    assignStorageKey as (
      registryOrKey: StorageKeyRegistry | string,
      options?:
        | (AssignStorageKeyOptions & { registry?: StorageKeyRegistry })
        | string,
      maybeOptions?: AssignStorageKeyOptions,
    ) => StorageKeyAssignment
  )(registryOrKey, options, maybeOptions).key;
}

/**
 * Reads an existing key and returns only the key string.
 */
export function getStorageKey(
  registry: StorageKeyRegistry,
  key: string,
  options?: LookupStorageKeyOptions,
): string | undefined;
export function getStorageKey(
  key: string,
  options?: LookupStorageKeyOptions & { registry?: StorageKeyRegistry },
): string | undefined;
export function getStorageKey(
  registryOrKey: StorageKeyRegistry | string,
  options?:
    | (LookupStorageKeyOptions & { registry?: StorageKeyRegistry })
    | string,
  maybeOptions?: LookupStorageKeyOptions,
): string | undefined {
  if (typeof registryOrKey === "string") {
    const lookupOptions = options as
      | (LookupStorageKeyOptions & { registry?: StorageKeyRegistry })
      | undefined;
    return (lookupOptions?.registry || getDefaultStorageKeyRegistry()).get(
      registryOrKey,
      lookupOptions,
    );
  }
  return registryOrKey.get(options as string, maybeOptions);
}

export const createStorageKeyRegistry = (options?: StorageKeyRegistryOptions) =>
  new StorageKeyRegistry(options);

/**
 * Alias for `resolveStorageKey`.
 *
 * @group storage_key_utils
 */
export const resolveBucketKey = resolveStorageKey;
/**
 * Alias for `resolveStorageKey`.
 *
 * @group storage_key_utils
 */
export const resolveObjectKey = resolveStorageKey;
/**
 * Alias for `assignStorageKey`.
 *
 * @group storage_key_utils
 */
export const assignBucketKey = assignStorageKey;
/**
 * Alias for `assignStorageKey`.
 *
 * @group storage_key_utils
 */
export const assignObjectKey = assignStorageKey;
/**
 * Alias for `getStorageKey`.
 *
 * @group storage_key_utils
 */
export const getBucketKey = getStorageKey;
/**
 * Alias for `getStorageKey`.
 *
 * @group storage_key_utils
 */
export const getObjectKey = getStorageKey;

/**
 * Alias for `normalizeStorageKey`.
 *
 * @group storage_key_utils
 */
export function normalizeBucketKey(
  input: string,
  options?: NormalizeStorageKeyOptions,
): string {
  return normalizeStorageKey(input, options);
}

/**
 * Alias for `normalizeStorageKey`.
 *
 * @group storage_key_utils
 */
export function normalizeObjectKey(
  input: string,
  options?: NormalizeStorageKeyOptions,
): string {
  return normalizeStorageKey(input, options);
}

/**
 * Alias for `isSafeStorageKey`.
 *
 * @group storage_key_utils
 */
export function isSafeBucketKey(
  input: string,
  options?: NormalizeStorageKeyOptions,
): boolean {
  return isSafeStorageKey(input, options);
}

/**
 * Alias for `isSafeStorageKey`.
 *
 * @group storage_key_utils
 */
export function isSafeObjectKey(
  input: string,
  options?: NormalizeStorageKeyOptions,
): boolean {
  return isSafeStorageKey(input, options);
}

export {
  StorageKeyRegistry as BucketKeyRegistry,
  StorageKeyRegistry as ObjectKeyRegistry,
};
