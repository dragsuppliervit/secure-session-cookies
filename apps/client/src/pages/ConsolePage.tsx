import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { RefreshCw, RotateCcw, Settings, BookOpen, ChevronDown, ChevronUp } from 'lucide-react';
import { HasspApiError, HasspClient } from '@hassp/client-sdk';
import type { MonitorSnapshotDto, RequestSummaryDto } from '@hassp/protocol';
import { StateBadge } from '../components/StatusBadge.js';
import { formatShortTime, useServerCountdown } from '../hooks/useServerCountdown.js';
import { GuideDrawer } from '../features/console/GuideDrawer.js';
import { LabTestStrip } from '../features/console/LabTestStrip.js';
import { RequestInspector } from '../features/console/RequestInspector.js';
import { RotationCard, SessionCookieCard } from '../features/console/SessionCookieCard.js';
import { SetupDrawer, type EphemeralWorkspaceCredentials } from '../features/console/SetupDrawer.js';

export function ConsolePage() {
  const client = useMemo(() => new HasspClient(window.location.origin), []);
  const [dbReady, setDbReady] = useState<boolean>(false);
  const [apiReachable, setApiReachable] = useState<boolean>(false);
  const [snapshot, setSnapshot] = useState<MonitorSnapshotDto | null>(null);
  const [selectedMode, setSelectedMode] = useState<'traditional' | 'hassp'>('hassp');
  const [setupOpen, setSetupOpen] = useState(false);
  const [guideOpen, setGuideOpen] = useState(false);
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);
  const [ephemeralCreds, setEphemeralCreds] = useState<EphemeralWorkspaceCredentials | null>(null);
  const [streamStatus, setStreamStatus] = useState<'CONNECTED' | 'POLLING' | 'STALE'>('POLLING');
  const [lastSyncAt, setLastSyncAt] = useState<string | null>(null);
  const [showPerf, setShowPerf] = useState(false);
  const [metrics, setMetrics] = useState<Awaited<ReturnType<HasspClient['getMonitorMetrics']>> | null>(
    null,
  );
  const [actionError, setActionError] = useState<string | null>(null);
  const [resetBusy, setResetBusy] = useState(false);
  const eventSourceRef = useRef<EventSource | null>(null);
  const latestSeqRef = useRef<number>(0);

  const checkHealthAndLoad = useCallback(async () => {
    try {
      await client.getReady();
      setApiReachable(true);
      setDbReady(true);
    } catch {
      setDbReady(false);
      try {
        const live = await fetch('/api/v1/health/live');
        setApiReachable(live.ok);
      } catch {
        setApiReachable(false);
      }
    }

    try {
      const snap = await client.getMonitorSnapshot();
      setSnapshot(snap);
      latestSeqRef.current = snap.latestSequence;
      setLastSyncAt(new Date().toISOString());
      setActionError(null);
    } catch (err) {
      if (err instanceof HasspApiError && (err.status === 401 || err.status === 410)) {
        setSnapshot(null);
        setSetupOpen(true);
      } else if (err instanceof HasspApiError && err.status === 403) {
        setActionError('Current browser profile holds a Bank Member cookie, not Controller C.');
      }
    }
  }, [client]);

  useEffect(() => {
    void checkHealthAndLoad();
  }, [checkHealthAndLoad]);

  // Bounded SSE stream with automatic reconnect & fallback polling
  useEffect(() => {
    if (!snapshot) return;

    let cancelled = false;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const startPollingFallback = () => {
      if (pollTimer) return;
      setStreamStatus('POLLING');
      pollTimer = setInterval(() => {
        void client
          .getMonitorSnapshot()
          .then((snap) => {
            if (cancelled) return;
            setSnapshot(snap);
            latestSeqRef.current = snap.latestSequence;
            setLastSyncAt(new Date().toISOString());
          })
          .catch(() => {
            if (!cancelled) setStreamStatus('STALE');
          });
      }, 2000);
    };

    const stopPollingFallback = () => {
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const connectSse = () => {
      if (cancelled) return;
      eventSourceRef.current?.close();
      const es = new EventSource(`/api/v1/monitor/stream?after=${latestSeqRef.current}`);
      eventSourceRef.current = es;

      es.onopen = () => {
        if (cancelled) return;
        setStreamStatus('CONNECTED');
        stopPollingFallback();
      };

      es.addEventListener('security_event', (ev) => {
        if (cancelled) return;
        try {
          const parsed = JSON.parse((ev as MessageEvent<string>).data) as {
            sequence: number;
            eventType: string;
            metadata: Record<string, unknown>;
          };
          latestSeqRef.current = Math.max(latestSeqRef.current, parsed.sequence);
          setLastSyncAt(new Date().toISOString());

          if (parsed.eventType === 'REQUEST_COMPLETED') {
            const reqDto = {
              ...(parsed.metadata as Omit<RequestSummaryDto, 'sequence'>),
              sequence: parsed.sequence,
            };
            setSnapshot((prev) => {
              if (!prev) return prev;
              if (prev.recentRequests.some((r) => r.id === reqDto.id)) return prev;
              return {
                ...prev,
                latestSequence: Math.max(prev.latestSequence, parsed.sequence),
                recentRequests: [reqDto, ...prev.recentRequests].slice(0, 50),
              };
            });
          }

          // Refresh full snapshot on state-changing or rotation events
          if (
            parsed.eventType === 'ROTATION_COMMITTED' ||
            parsed.eventType === 'SESSION_BECAME_DORMANT' ||
            parsed.eventType === 'FAMILY_LOCKED' ||
            parsed.eventType === 'FAMILY_TERMINATED' ||
            parsed.eventType === 'HASSP_LOGIN_COMPLETED' ||
            parsed.eventType === 'TRADITIONAL_LOGIN' ||
            parsed.eventType === 'TRADITIONAL_LOGOUT' ||
            parsed.eventType === 'MEMBER_JOINED'
          ) {
            void client.getMonitorSnapshot().then((snap) => {
              if (!cancelled) {
                setSnapshot(snap);
                latestSeqRef.current = snap.latestSequence;
              }
            });
          }
        } catch {
          // ignore parse errors
        }
      });

      es.addEventListener('stream_rotate', () => {
        es.close();
        if (!cancelled) {
          reconnectTimer = setTimeout(connectSse, 500);
        }
      });

      es.addEventListener('stream_closed', () => {
        es.close();
        if (!cancelled) {
          setStreamStatus('STALE');
          void checkHealthAndLoad();
        }
      });

      es.onerror = () => {
        es.close();
        if (!cancelled) {
          startPollingFallback();
          reconnectTimer = setTimeout(connectSse, 4000);
        }
      };
    };

    connectSse();

    // Also refresh snapshot periodically every 5s to keep server-derived deadlines accurate when idle
    const deadlineSync = setInterval(() => {
      if (!cancelled) {
        void client.getMonitorSnapshot().then((snap) => {
          if (!cancelled) {
            setSnapshot(snap);
            latestSeqRef.current = snap.latestSequence;
          }
        }).catch(() => undefined);
      }
    }, 5000);

    return () => {
      cancelled = true;
      eventSourceRef.current?.close();
      stopPollingFallback();
      if (reconnectTimer) clearTimeout(reconnectTimer);
      clearInterval(deadlineSync);
    };
  }, [client, snapshot?.workspace.id, checkHealthAndLoad]);

  useEffect(() => {
    if (!showPerf || !snapshot) return;
    void client.getMonitorMetrics().then(setMetrics).catch(() => undefined);
  }, [showPerf, snapshot, client]);

  const activeClientView = snapshot
    ? selectedMode === 'hassp'
      ? snapshot.clients.hassp
      : snapshot.clients.traditional
    : null;

  const idleCountdown = useServerCountdown(
    activeClientView?.idleDeadline,
    snapshot?.workspace.serverNow,
  );
  const recCountdown = useServerCountdown(
    activeClientView?.recoveryDeadline,
    snapshot?.workspace.serverNow,
  );
  const absCountdown = useServerCountdown(
    activeClientView?.absoluteExpiresAt,
    snapshot?.workspace.serverNow,
  );

  const handleReset = async () => {
    setResetBusy(true);
    setActionError(null);
    try {
      const res = await client.resetWorkspace();
      setEphemeralCreds(res.credentials);
      setResetConfirmOpen(false);
      setSetupOpen(true);
      await checkHealthAndLoad();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Workspace reset failed');
    } finally {
      setResetBusy(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-100 text-slate-900">
      {/* Compact sticky header */}
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white px-4 py-2.5">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="text-sm font-bold tracking-tight text-slate-900">
              HASSP / SERVER CONSOLE
            </span>
            <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] text-slate-700">
              {window.location.protocol === 'https:' ? 'LOCAL HTTPS' : 'HTTP'} ·{' '}
              {dbReady ? 'DB READY' : apiReachable ? 'DB UNAVAILABLE' : 'OFFLINE'}
            </span>
            {snapshot && (
              <span className="font-mono text-xs text-slate-600">
                Workspace: <strong>{snapshot.workspace.label}</strong>
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-mono text-[11px] text-slate-500">
              {streamStatus} {lastSyncAt ? `(${formatShortTime(lastSyncAt)})` : ''}
            </span>
            <button
              type="button"
              onClick={() => void checkHealthAndLoad()}
              className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 hover:bg-slate-50"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Reconnect
            </button>
            <button
              type="button"
              onClick={() => setSetupOpen(true)}
              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-slate-900 px-2.5 py-1 font-medium text-white hover:bg-slate-800"
            >
              <Settings className="h-3.5 w-3.5" />
              Setup clients
            </button>
            {snapshot && (
              <button
                type="button"
                onClick={() => setResetConfirmOpen(true)}
                className="inline-flex items-center gap-1 rounded border border-rose-200 bg-rose-50 px-2.5 py-1 font-medium text-rose-800 hover:bg-rose-100"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Reset demo
              </button>
            )}
            <button
              type="button"
              onClick={() => setGuideOpen(true)}
              className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2.5 py-1 hover:bg-slate-50"
            >
              <BookOpen className="h-3.5 w-3.5" />
              Guide
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-3 p-3 sm:p-4">
        {actionError && (
          <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
            {actionError}
          </div>
        )}

        {/* Client selector & live server-derived timers */}
        <section className="rounded border border-slate-200 bg-white p-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-semibold text-slate-700">Observe profile:</span>
              <button
                type="button"
                onClick={() => setSelectedMode('traditional')}
                className={`inline-flex items-center gap-2 rounded border px-2.5 py-1 ${
                  selectedMode === 'traditional'
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : 'border-slate-200 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                <span>Traditional (A)</span>
                <StateBadge state={snapshot?.clients.traditional.state ?? 'UNKNOWN'} />
              </button>
              <button
                type="button"
                onClick={() => setSelectedMode('hassp')}
                className={`inline-flex items-center gap-2 rounded border px-2.5 py-1 ${
                  selectedMode === 'hassp'
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : 'border-slate-200 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                <span>HASSP (B)</span>
                <StateBadge state={snapshot?.clients.hassp.state ?? 'UNKNOWN'} />
              </button>
              <span className="text-[11px] text-slate-500">
                (Observation filter only — switch real browser windows for A/B)
              </span>
            </div>

            {activeClientView && (
              <div className="flex flex-wrap items-center gap-4 font-mono text-xs">
                {selectedMode === 'hassp' && (
                  <span>
                    Gen <strong>{String(activeClientView.generation ?? 0).padStart(2, '0')}</strong>{' '}
                    · Risk <strong>{activeClientView.riskLevel ?? 'N/A'}</strong>
                  </span>
                )}
                <span>
                  Idle <strong>{idleCountdown.text}</strong>
                </span>
                {selectedMode === 'hassp' && (
                  <span>
                    Recovery <strong>{recCountdown.text}</strong>
                  </span>
                )}
                <span>
                  Hard expiry <strong>{absCountdown.text}</strong>
                </span>
              </div>
            )}
          </div>
        </section>

        {/* Request List & Decision Inspector */}
        <RequestInspector
          requests={snapshot?.recentRequests ?? []}
          selectedClient={selectedMode}
        />

        {/* Session/Cookies & Recovery Before/After */}
        <section className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <SessionCookieCard client={activeClientView} />
          <RotationCard rotation={snapshot?.latestRotation ?? null} />
        </section>

        {/* Controlled Synthetic Lab */}
        <LabTestStrip
          client={client}
          labEnabled={snapshot?.workspace.labEnabled ?? false}
          results={snapshot?.labResults ?? []}
          onResult={(res) => {
            setSnapshot((prev) => {
              if (!prev) return prev;
              const others = prev.labResults.filter((r) => r.scenarioId !== res.scenarioId);
              return { ...prev, labResults: [res, ...others] };
            });
          }}
        />

        {/* Secondary collapsible performance & policy summary */}
        <section className="rounded border border-slate-200 bg-white p-3 text-xs">
          <button
            type="button"
            onClick={() => setShowPerf((v) => !v)}
            className="flex w-full items-center justify-between font-semibold text-slate-700"
          >
            <span>Performance Summary &amp; Active Protocol Policy</span>
            {showPerf ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
          </button>

          {showPerf && snapshot && (
            <div className="mt-3 space-y-3 border-t border-slate-100 pt-3">
              <div className="grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-5">
                <div className="rounded bg-slate-50 p-2">
                  <div className="text-slate-500">Idle timeout</div>
                  <div className="font-mono font-semibold">
                    {snapshot.workspace.policy.idleTimeoutSeconds}s
                  </div>
                </div>
                <div className="rounded bg-slate-50 p-2">
                  <div className="text-slate-500">Access TTL</div>
                  <div className="font-mono font-semibold">
                    {snapshot.workspace.policy.accessTokenTtlSeconds}s
                  </div>
                </div>
                <div className="rounded bg-slate-50 p-2">
                  <div className="text-slate-500">Recovery window</div>
                  <div className="font-mono font-semibold">
                    {snapshot.workspace.policy.recoveryWindowSeconds}s
                  </div>
                </div>
                <div className="rounded bg-slate-50 p-2">
                  <div className="text-slate-500">Hard expiry</div>
                  <div className="font-mono font-semibold">
                    {snapshot.workspace.policy.absoluteSessionTtlSeconds}s
                  </div>
                </div>
                <div className="rounded bg-slate-50 p-2">
                  <div className="text-slate-500">Challenge TTL</div>
                  <div className="font-mono font-semibold">
                    {snapshot.workspace.policy.challengeTtlSeconds}s
                  </div>
                </div>
              </div>

              {metrics && (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-[11px]">
                    <thead>
                      <tr className="border-b border-slate-200 text-slate-500">
                        <th className="py-1">Mode</th>
                        <th className="py-1">Samples</th>
                        <th className="py-1">Denied</th>
                        <th className="py-1">Median (server)</th>
                        <th className="py-1">p95 (server)</th>
                      </tr>
                    </thead>
                    <tbody>
                      {metrics.requestsByMode.map((m) => (
                        <tr key={m.mode} className="border-b border-slate-100">
                          <td className="py-1 font-mono font-semibold">{m.mode}</td>
                          <td className="py-1 font-mono">{m.sampleCount}</td>
                          <td className="py-1 font-mono">{m.deniedCount}</td>
                          <td className="py-1 font-mono">{m.p50Ms ?? '—'} ms</td>
                          <td className="py-1 font-mono">{m.p95Ms ?? '—'} ms</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </section>
      </main>

      <SetupDrawer
        open={setupOpen}
        onClose={() => setSetupOpen(false)}
        client={client}
        snapshot={snapshot}
        dbReady={dbReady}
        ephemeralCreds={ephemeralCreds}
        onWorkspaceCreated={(creds) => {
          setEphemeralCreds(creds);
          void checkHealthAndLoad();
        }}
      />

      <GuideDrawer
        open={guideOpen}
        onClose={() => setGuideOpen(false)}
        snapshot={snapshot}
      />

      {resetConfirmOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Confirm workspace reset"
        >
          <div className="w-full max-w-md rounded border border-slate-200 bg-white p-4 shadow-lg">
            <h2 className="text-sm font-semibold text-slate-900">Reset Demo Workspace?</h2>
            <p className="mt-2 text-xs text-slate-600">
              This revokes only your current workspace (sessions A &amp; B, join grants, challenges,
              and dummy balances) and provisions a fresh workspace with new one-time credentials.
              Profiles A &amp; B will need new join codes.
            </p>
            <div className="mt-4 flex justify-end gap-2 text-xs">
              <button
                type="button"
                onClick={() => setResetConfirmOpen(false)}
                className="rounded border border-slate-200 px-3 py-1.5 hover:bg-slate-50"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={resetBusy}
                onClick={handleReset}
                className="rounded bg-rose-700 px-3 py-1.5 font-medium text-white hover:bg-rose-800 disabled:opacity-50"
              >
                {resetBusy ? 'Resetting...' : 'Confirm Reset'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
