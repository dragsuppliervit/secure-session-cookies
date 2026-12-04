export type TabBroadcastMessage =
  | { type: 'METADATA_UPDATED'; sid: string; gen: number; state: string }
  | { type: 'SESSION_ENDED'; reason: string };

export class TabCoordinator {
  private readonly inMemoryMutex = new Map<string, Promise<unknown>>();
  private channel: BroadcastChannel | null = null;

  constructor(
    channelKey: string,
    onMessage?: (msg: TabBroadcastMessage) => void,
  ) {
    if (typeof globalThis.BroadcastChannel !== 'undefined') {
      this.channel = new BroadcastChannel(`hassp_meta_${channelKey}`);
      if (onMessage) {
        this.channel.onmessage = (ev) => {
          if (ev.data && typeof ev.data === 'object') {
            onMessage(ev.data as TabBroadcastMessage);
          }
        };
      }
    }
  }

  async withLock<T>(lockName: string, fn: () => Promise<T>): Promise<T> {
    if (
      typeof globalThis.navigator !== 'undefined' &&
      'locks' in globalThis.navigator &&
      typeof globalThis.navigator.locks?.request === 'function'
    ) {
      return globalThis.navigator.locks.request(`hassp_${lockName}`, async () => fn());
    }

    const prev = this.inMemoryMutex.get(lockName) ?? Promise.resolve();
    const run = prev.then(fn, fn);
    this.inMemoryMutex.set(lockName, run);
    try {
      return await run;
    } finally {
      if (this.inMemoryMutex.get(lockName) === run) {
        this.inMemoryMutex.delete(lockName);
      }
    }
  }

  broadcast(msg: TabBroadcastMessage): void {
    try {
      this.channel?.postMessage(msg);
    } catch {
      // ignore if channel closed
    }
  }

  close(): void {
    try {
      this.channel?.close();
    } catch {
      // ignore
    }
  }
}
