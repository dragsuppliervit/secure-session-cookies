import { useEffect, useState } from 'react';

export function formatCountdownMs(remainingMs: number | null): string {
  if (remainingMs === null || Number.isNaN(remainingMs)) return '—';
  const clamped = Math.max(0, Math.floor(remainingMs / 1000));
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export function formatShortTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return '—';
  return dt.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export function useServerCountdown(
  deadlineIso: string | null | undefined,
  serverNowIso: string | null | undefined,
  onZero?: () => void,
): { text: string; remainingMs: number | null; expired: boolean } {
  const [tick, setTick] = useState(0);

  // Offset = serverNow - localNow at sync time
  const offsetMs = serverNowIso ? new Date(serverNowIso).getTime() - Date.now() : 0;

  useEffect(() => {
    if (!deadlineIso) return;
    const id = setInterval(() => {
      setTick((t) => t + 1);
    }, 500);
    return () => clearInterval(id);
  }, [deadlineIso]);

  const remainingMs = deadlineIso
    ? new Date(deadlineIso).getTime() - (Date.now() + offsetMs)
    : null;
  const expired = remainingMs !== null && remainingMs <= 0;

  useEffect(() => {
    if (expired && onZero) {
      onZero();
    }
  }, [expired, onZero, tick]);

  return {
    text: formatCountdownMs(remainingMs),
    remainingMs,
    expired,
  };
}
