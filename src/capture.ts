import { boundsMaximum, boundsNew, type Bounds, type MaximaKey } from "@bounded-authority-protocol/verifier";

type Check = (value: unknown) => boolean;
type Fields = Readonly<Record<string, Check>>;

/** @internal */
export const text = (value: unknown): value is string => typeof value === "string";
/** @internal */
export const bytes = (value: unknown): value is Uint8Array => value instanceof Uint8Array;
/** @internal */
export const integer = (value: unknown): value is number => Number.isSafeInteger(value);
/** @internal */
export const nonzeroDigest = (value: unknown): value is Uint8Array =>
  bytes(value) && value.length === 32 && new Uint8Array(value).some(byte => byte !== 0);
/** @internal */
export const strings = (value: unknown): boolean => Array.isArray(value) && value.every(text);

/** @internal */
export function dataObject(value: unknown): value is object {
  if (value === null || typeof value !== "object") return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === null || prototype === Object.prototype;
}

function dataMember(source: object, key: string): unknown {
  const property = Object.getOwnPropertyDescriptor(source, key);
  if (property === undefined || !Object.hasOwn(property, "value")) throw new TypeError("data property required");
  return property.value as unknown;
}

// Preserve byte arrays, Maps and Tagged numeric tags when taking a private copy. Always read
// data descriptors. In particular, array holes and accessors never supply input values.
function copy(item: unknown, seen: WeakMap<object, unknown>): unknown {
  if (item === null || typeof item === "string" || typeof item === "boolean" || typeof item === "number") return item;
  if (typeof item !== "object") throw new TypeError("invalid data");
  if (seen.has(item)) {
    const captured = seen.get(item);
    if (captured === undefined) throw new TypeError("cyclic data");
    return captured;
  }
  seen.set(item, undefined);
  let captured: unknown;
  if (bytes(item)) {
    captured = new Uint8Array(item);
  } else if (Array.isArray(item)) {
    const length = dataMember(item, "length");
    if (!integer(length) || length < 0) throw new TypeError("invalid array length");
    const result: unknown[] = [];
    for (let i = 0; i < length; i++) result.push(copy(dataMember(item, String(i)), seen));
    captured = result;
  } else if (item instanceof Map) {
    const result = new Map<string, unknown>();
    for (const [key, value] of Map.prototype.entries.call(item) as Iterable<[unknown, unknown]>) {
      if (typeof key !== "string") throw new TypeError("invalid map key");
      result.set(key, copy(value, seen));
    }
    captured = result;
  } else if (dataObject(item)) {
    captured = Object.fromEntries(Reflect.ownKeys(item).map(key => {
      if (typeof key !== "string") throw new TypeError("invalid property");
      return [key, copy(dataMember(item, key), seen)];
    }));
  } else {
    throw new TypeError("invalid data object");
  }
  seen.set(item, captured);
  return captured;
}

/** @internal */
export function fields<T>(source: unknown, required: Fields, optional: Fields = {}, pick = false): T {
  if (!dataObject(source) || (!pick && Reflect.ownKeys(source).some(key =>
    typeof key !== "string" || (!Object.hasOwn(required, key) && !Object.hasOwn(optional, key))))) {
    throw new TypeError("invalid input fields");
  }
  const result: [string, unknown][] = [];
  const seen = new WeakMap<object, unknown>();
  for (const [key, validate] of [...Object.entries(required), ...Object.entries(optional)]) {
    if (Object.hasOwn(optional, key) && !Object.hasOwn(source, key)) continue;
    const value = copy(dataMember(source, key), seen);
    if (!validate(value)) throw new TypeError("invalid input field");
    result.push([key, value]);
  }
  return Object.fromEntries(result) as T;
}

/** @internal */
export function captureBounds(source: Bounds | undefined): Bounds {
  if (source === undefined) return boundsMaximum();
  const { maximum, overrides } = source;
  if (maximum === null || typeof maximum !== "object" || !(overrides instanceof Map)) {
    throw new TypeError("invalid bounds");
  }
  for (const key of overrides.keys()) if (typeof key !== "string") throw new TypeError("invalid bounds");
  return boundsNew(Object.fromEntries(overrides));
}

/** @internal */
export function ownBounds(source: unknown): Bounds {
  if (!dataObject(source) || Reflect.ownKeys(source).some(key => key !== "maximum" && key !== "overrides")) {
    throw new TypeError("invalid bounds");
  }
  const maximum = dataMember(source, "maximum");
  const overrides = dataMember(source, "overrides");
  if (maximum === null || typeof maximum !== "object" || !(overrides instanceof Map)) throw new TypeError("invalid bounds");
  const safeOverrides = new Map(Map.prototype.entries.call(overrides) as Iterable<[MaximaKey, number]>);
  return captureBounds({ maximum: boundsMaximum().maximum, overrides: safeOverrides });
}

/** @internal */
export const nowSeconds = (): number => Math.floor(Date.now() / 1000);
