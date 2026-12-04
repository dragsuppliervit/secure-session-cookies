import { useState } from 'react';
import type { LabScenarioId, LabTestResultDto } from '@hassp/protocol';
import type { HasspClient } from '@hassp/client-sdk';
import { StateBadge } from '../../components/StatusBadge.js';

interface LabTestStripProps {
  client: HasspClient;
  labEnabled: boolean;
  results: LabTestResultDto[];
  onResult: (res: LabTestResultDto) => void;
}

const PRIMARY_TESTS: Array<{ id: LabScenarioId; label: string }> = [
  { id: 'COOKIE_COPY', label: 'Cookie-only comparison' },
  { id: 'REPLAY', label: 'Replay comparison' },
  { id: 'OLD_GENERATION', label: 'Old-generation test' },
];

const SECONDARY_TESTS: Array<{ id: LabScenarioId; label: string }> = [
  { id: 'WRONG_KEY', label: 'Wrong key' },
  { id: 'WRONG_PURPOSE', label: 'Wrong purpose (RT on bank)' },
  { id: 'EXPIRED_PROOF', label: 'Expired proof' },
  { id: 'CONCURRENT_ROTATION', label: 'Concurrent rotation race' },
];

export function LabTestStrip({ client, labEnabled, results, onResult }: LabTestStripProps) {
  const [runningId, setRunningId] = useState<LabScenarioId | null>(null);
  const [showMore, setShowMore] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const runTest = async (id: LabScenarioId) => {
    setRunningId(id);
    setError(null);
    try {
      const res = await client.runLabScenario(id);
      onResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Test execution failed');
    } finally {
      setRunningId(null);
    }
  };

  return (
    <section className="rounded border border-slate-200 bg-white p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="font-semibold uppercase tracking-wide text-slate-700">
            Controlled Synthetic Fixture Lab
          </h2>
          <p className="text-[11px] text-slate-500">
            Runs isolated ephemeral HTTP fixtures through real server guards (never touches live A/B).
          </p>
        </div>
        <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[10px] text-slate-600">
          {labEnabled ? 'LOCAL RESTRICTED LAB' : 'DISABLED IN HOSTED DEMO'}
        </span>
      </div>

      <div className="mt-2.5 flex flex-wrap items-center gap-2">
        {PRIMARY_TESTS.map((t) => (
          <button
            key={t.id}
            type="button"
            disabled={!labEnabled || runningId !== null}
            onClick={() => runTest(t.id)}
            className="rounded border border-slate-300 bg-slate-900 px-3 py-1.5 text-xs font-medium text-white hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {runningId === t.id ? 'Running...' : t.label}
          </button>
        ))}

        <button
          type="button"
          onClick={() => setShowMore((v) => !v)}
          className="rounded border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-700 hover:bg-slate-100"
        >
          {showMore ? 'Hide extra tests' : 'More tests ▸'}
        </button>
      </div>

      {showMore && (
        <div className="mt-2 flex flex-wrap gap-2 border-t border-slate-100 pt-2">
          {SECONDARY_TESTS.map((t) => (
            <button
              key={t.id}
              type="button"
              disabled={!labEnabled || runningId !== null}
              onClick={() => runTest(t.id)}
              className="rounded border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
            >
              {runningId === t.id ? 'Running...' : t.label}
            </button>
          ))}
        </div>
      )}

      {error && (
        <div className="mt-2 rounded border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800">
          {error}
        </div>
      )}

      {results.length > 0 && (
        <div className="mt-3 space-y-1.5 border-t border-slate-100 pt-2">
          {results.map((r) => (
            <div
              key={r.runId}
              className="flex flex-wrap items-start justify-between gap-2 rounded border border-slate-200 bg-slate-50 p-2"
            >
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-slate-900">{r.title}</span>
                  <span className="rounded bg-white px-1.5 py-0.5 font-mono text-[10px] text-slate-600 border border-slate-200">
                    {r.evidenceLevel}
                  </span>
                  <span className="font-mono text-[10px] text-slate-500">{r.durationMs}ms</span>
                </div>
                <p className="mt-0.5 text-[11px] text-slate-700">{r.safeSummary}</p>
                <p className="mt-0.5 text-[10px] text-slate-500">Hypothesis: {r.hypothesis}</p>
              </div>
              <StateBadge state={r.status} />
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
