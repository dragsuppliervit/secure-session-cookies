import type { NonExportableKeyBundle } from './crypto.js';

export interface StoredSessionMetadata {
  sid: string;
  gen: number;
  accessCid: string | null;
  recoveryCid: string;
  keyBundle: NonExportableKeyBundle;
}

export interface StoredWorkspaceClientState {
  id: string; // `${origin}::${workspaceId}`
  deviceKeyPair?: NonExportableKeyBundle;
  activeSession?: StoredSessionMetadata;
  pendingSession?: NonExportableKeyBundle;
  updatedAt: number;
}

const DB_NAME = 'hassp_sdk_store';
const DB_VERSION = 1;
const STORE_NAME = 'client_keys';

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = globalThis.indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'id' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error('IndexedDB open error'));
  });
}

export class HasspKeyStore {
  private readonly memoryFallback = new Map<string, StoredWorkspaceClientState>();

  private keyFor(origin: string, workspaceId: string): string {
    return `${origin}::${workspaceId}`;
  }

  private hasIndexedDb(): boolean {
    return typeof globalThis.indexedDB !== 'undefined';
  }

  async getState(origin: string, workspaceId: string): Promise<StoredWorkspaceClientState | null> {
    const id = this.keyFor(origin, workspaceId);
    if (!this.hasIndexedDb()) {
      return this.memoryFallback.get(id) ?? null;
    }
    const db = await openDb();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readonly');
        const store = tx.objectStore(STORE_NAME);
        const req = store.get(id);
        req.onsuccess = () => resolve((req.result as StoredWorkspaceClientState | undefined) ?? null);
        req.onerror = () => reject(req.error ?? new Error('IndexedDB get error'));
      });
    } finally {
      db.close();
    }
  }

  async putState(
    origin: string,
    workspaceId: string,
    state: Omit<StoredWorkspaceClientState, 'id' | 'updatedAt'>,
  ): Promise<void> {
    const id = this.keyFor(origin, workspaceId);
    const full: StoredWorkspaceClientState = {
      ...state,
      id,
      updatedAt: Date.now(),
    };
    if (!this.hasIndexedDb()) {
      this.memoryFallback.set(id, full);
      return;
    }
    const db = await openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        const store = tx.objectStore(STORE_NAME);
        const req = store.put(full);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error ?? new Error('IndexedDB put error'));
      });
    } finally {
      db.close();
    }
  }

  async clearState(origin: string, workspaceId: string): Promise<void> {
    const id = this.keyFor(origin, workspaceId);
    if (!this.hasIndexedDb()) {
      this.memoryFallback.delete(id);
      return;
    }
    const db = await openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        const store = tx.objectStore(STORE_NAME);
        const req = store.delete(id);
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error ?? new Error('IndexedDB delete error'));
      });
    } finally {
      db.close();
    }
  }

  async clearAll(): Promise<void> {
    this.memoryFallback.clear();
    if (!this.hasIndexedDb()) return;
    const db = await openDb();
    try {
      await new Promise<void>((resolve, reject) => {
        const tx = db.transaction(STORE_NAME, 'readwrite');
        const store = tx.objectStore(STORE_NAME);
        const req = store.clear();
        req.onsuccess = () => resolve();
        req.onerror = () => reject(req.error ?? new Error('IndexedDB clear error'));
      });
    } finally {
      db.close();
    }
  }
}
