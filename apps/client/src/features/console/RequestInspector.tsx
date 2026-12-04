import { useState } from 'react';
import type { RequestSummaryDto } from '@hassp/protocol';
import { DecisionBadge } from '../../components/StatusBadge.js';
import { formatShortTime } from '../../hooks/useServerCountdown.js';

interface RequestInspectorProps {
  requests: RequestSummaryDto[];
  selectedClient: 'traditional' | 'hassp';
}

export function RequestInspector({ requests, selectedClient }: RequestInspectorProps) {
  const [filter, setFilter] = useState<'all' | 'selected' | 'lab'>('all');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [safeView, setSafeView] = useState<'none' | 'request' | 'response'>('none');

  const filtered = requests.filter((r) => {
    if (filter === 'selected') return r.mode === selectedClient;
    if (filter === 'lab') return r.mode === 'lab' || r.category === 'lab';
    return true;
  });

  const activeReq =
    filtered.find((r) => r.id === selectedId) ?? filtered[0] ?? null;

  return (
    <section className="grid grid-cols-1 gap-3 md:grid-cols-2">
      {/* Left: Request list */}
      <div className="rounded border border-slate-200 bg-white p-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Requests (latest first)
          </h2>
          <div className="flex gap-1 text-[11px]">
            {(
              [
                ['all', 'All'],
                ['selected', selectedClient === 'hassp' ? 'HASSP B' : 'Trad A'],
                ['lab', 'Lab'],
              ] as const
            ).map(([val, label]) => (
              <button
                key={val}
                type="button"
                onClick={() => setFilter(val)}
                className={`rounded border px-2 py-0.5 ${
                  filter === val
                    ? 'border-slate-900 bg-slate-900 text-white'
                    : 'border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="mt-2 max-h-64 space-y-1 overflow-y-auto">
          {filtered.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">
              No bank or auth requests recorded yet. Sign in and click Check balance in A or B.
            </p>
          ) : (
            filtered.map((req) => {
              const isSelected = activeReq?.id === req.id;
              const statusCls =
                req.httpStatus < 400
                  ? 'text-emerald-700 bg-emerald-50 border-emerald-200'
                  : 'text-rose-700 bg-rose-50 border-rose-200';
              return (
                <button
                  key={req.id}
                  type="button"
                  onClick={() => {
                    setSelectedId(req.id);
                    setSafeView('none');
                  }}
                  className={`flex w-full items-center justify-between gap-2 rounded border px-2 py-1.5 text-left text-xs ${
                    isSelected
                      ? 'border-slate-800 bg-slate-100'
                      : 'border-slate-100 hover:bg-slate-50'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5">
                      <span className="font-mono text-[10px] font-semibold text-slate-500">
                        [{req.clientLabel}]
                      </span>
                      <span className="font-mono font-semibold text-slate-900">{req.method}</span>
                      <span className="truncate font-mono text-[11px] text-slate-700">
                        {req.routeTemplate.replace('/api/v1', '')}
                      </span>
                    </div>
                    <div className="mt-0.5 text-[10px] text-slate-500">
                      {formatShortTime(req.at)} · {req.elapsedMs}ms · {req.safeResultCode ?? ''}
                    </div>
                  </div>
                  <span className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[11px] font-semibold ${statusCls}`}>
                    {req.httpStatus}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Right: Selected request inspector */}
      <div className="rounded border border-slate-200 bg-white p-3">
        <div className="flex items-center justify-between border-b border-slate-100 pb-2">
          <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
            Selected Request Decisions
          </h2>
          {activeReq && (
            <span className="font-mono text-[11px] text-slate-500">
              {activeReq.elapsedMs}ms
            </span>
          )}
        </div>

        {!activeReq ? (
          <p className="py-8 text-center text-xs text-slate-500">
            Select a request to inspect server guard decisions.
          </p>
        ) : (
          <div className="mt-2 space-y-2.5 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2 rounded bg-slate-50 px-2.5 py-1.5 font-mono text-[11px]">
              <span className="font-semibold text-slate-900">
                {activeReq.method} {activeReq.routeTemplate}
              </span>
              <span
                className={
                  activeReq.httpStatus < 400
                    ? 'font-semibold text-emerald-700'
                    : 'font-semibold text-rose-700'
                }
              >
                HTTP {activeReq.httpStatus}
              </span>
            </div>

            <div className="space-y-1">
              {activeReq.checks.length === 0 ? (
                <p className="text-slate-500">No detailed checks recorded.</p>
              ) : (
                activeReq.checks.map((chk, idx) => (
                  <div
                    key={`${chk.label}-${idx}`}
                    className="flex items-center justify-between gap-2 border-b border-slate-100 py-1 last:border-b-0"
                  >
                    <div>
                      <span className="text-slate-800">{chk.label}</span>
                      {chk.reasonCode && (
                        <span className="ml-1.5 font-mono text-[10px] text-slate-500">
                          ({chk.reasonCode})
                        </span>
                      )}
                    </div>
                    <DecisionBadge decision={chk.result} />
                  </div>
                ))
              )}
            </div>

            <div className="flex gap-2 pt-1">
              <button
                type="button"
                onClick={() => setSafeView(safeView === 'request' ? 'none' : 'request')}
                className="rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
              >
                {safeView === 'request' ? 'Hide safe request' : 'Safe request'}
              </button>
              <button
                type="button"
                onClick={() => setSafeView(safeView === 'response' ? 'none' : 'response')}
                className="rounded border border-slate-200 bg-slate-50 px-2 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100"
              >
                {safeView === 'response' ? 'Hide safe response' : 'Safe response'}
              </button>
            </div>

            {safeView === 'request' && (
              <pre className="overflow-x-auto rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[11px] text-slate-700">
                {JSON.stringify(
                  {
                    method: activeReq.method,
                    routeTemplate: activeReq.routeTemplate,
                    mode: activeReq.mode,
                    cookiePresent: activeReq.safeRequestMeta?.cookiePresent ?? false,
                    proofPresent: activeReq.safeRequestMeta?.proofPresent ?? false,
                    bodyCategory: activeReq.safeRequestMeta?.bodyCategory ?? 'unknown',
                    note: 'Raw tokens, headers, and bodies are redacted by policy.',
                  },
                  null,
                  2,
                )}
              </pre>
            )}
            {safeView === 'response' && (
              <pre className="overflow-x-auto rounded border border-slate-200 bg-slate-50 p-2 font-mono text-[11px] text-slate-700">
                {JSON.stringify(
                  {
                    httpStatus: activeReq.httpStatus,
                    resultLabel: activeReq.safeResponseMeta?.resultLabel ?? 'Unknown',
                    safeResultCode: activeReq.safeResultCode ?? 'OK',
                    elapsedMs: activeReq.elapsedMs,
                  },
                  null,
                  2,
                )}
              </pre>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
