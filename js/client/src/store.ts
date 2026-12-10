/** Where the client keeps its key-bound session, and the e2ee entry point the identity key, between page loads. Values
 * are structured-clone data and `CryptoKey` objects. */
export interface KeyValueStore {
  get(key: string): Promise<unknown>;
  set(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  /** Optional. Reads the value of `key` and writes `change(value)` in the same step, so that no other tab writes
   * between the read and the write. `change` returns the value to write, `null` to delete the value, or `undefined` to
   * keep it. The answer is `true` if it wrote. Without it, the client reads and writes in two steps. */
  update?(key: string, change: (value: unknown) => unknown): Promise<boolean>;
}

/** {@link KeyValueStore.update}, or a read and a write when the store has no `update`. */
export async function update(store: KeyValueStore, key: string, change: (value: unknown) => unknown): Promise<boolean> {
  if (store.update) return store.update(key, change);
  const next = change(await store.get(key));
  if (next === undefined) return false;
  await (next === null ? store.delete(key) : store.set(key, next));
  return true;
}

/** A store in memory: it ends with the page. The default. */
export function memoryStore(): KeyValueStore {
  const values = new Map<string, unknown>();
  return {
    get: async (key) => values.get(key),
    set: async (key, value) => void values.set(key, value),
    delete: async (key) => void values.delete(key),
    update: async (key, change) => {
      const next = change(values.get(key));
      if (next === undefined) return false;
      if (next === null) values.delete(key);
      else values.set(key, next);
      return true;
    },
  };
}

/** A store in IndexedDB, in the database `name`. A non-extractable `CryptoKey` stays non-extractable there. */
export function indexedDbStore(name = "auth-chad"): KeyValueStore {
  let opened: Promise<IDBDatabase> | undefined;
  const db = () =>
    (opened ??= new Promise((resolve, reject) => {
      const req = indexedDB.open(name, 1);
      req.onupgradeneeded = () => req.result.createObjectStore("values");
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    }));
  const run = async <T>(mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> => {
    const store = (await db()).transaction("values", mode).objectStore("values");
    return new Promise((resolve, reject) => {
      const req = f(store);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  };
  return {
    get: (key) => run("readonly", (s) => s.get(key)),
    set: async (key, value) => void (await run("readwrite", (s) => s.put(value, key))),
    delete: async (key) => void (await run("readwrite", (s) => s.delete(key))),
    update: async (key, change) => {
      const tx = (await db()).transaction("values", "readwrite");
      const s = tx.objectStore("values");
      return new Promise((resolve, reject) => {
        let wrote = false;
        const req = s.get(key);
        req.onsuccess = () => {
          try {
            const next = change(req.result);
            if (next === undefined) return;
            wrote = true;
            if (next === null) s.delete(key);
            else s.put(next, key);
          } catch (e) {
            tx.abort();
            reject(e);
          }
        };
        tx.oncomplete = () => resolve(wrote);
        tx.onabort = () => reject(tx.error);
      });
    },
  };
}
