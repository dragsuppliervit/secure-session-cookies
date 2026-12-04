import type { Decision } from '@hassp/protocol';

export function StateBadge({ state }: { state: string }) {
  const normalized = state.toUpperCase();
  let cls = 'bg-slate-100 text-slate-700 border-slate-300';
  let dot = 'bg-slate-400';

  if (normalized === 'ACTIVE' || normalized === 'PASS' || normalized === 'READY') {
    cls = 'bg-emerald-50 text-emerald-800 border-emerald-200';
    dot = 'bg-emerald-600';
  } else if (normalized === 'DORMANT' || normalized === 'RECOVERING' || normalized === 'STALE') {
    cls = 'bg-amber-50 text-amber-800 border-amber-200';
    dot = 'bg-amber-500';
  } else if (
    normalized === 'LOCKED' ||
    normalized === 'TERMINATED' ||
    normalized === 'EXPIRED' ||
    normalized === 'FAIL' ||
    normalized === 'REVOKED'
  ) {
    cls = 'bg-rose-50 text-rose-800 border-rose-200';
    dot = 'bg-rose-600';
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-medium ${cls}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dot}`} aria-hidden="true" />
      <span>{normalized}</span>
    </span>
  );
}

export function DecisionBadge({ decision }: { decision: Decision }) {
  const styles: Record<Decision, string> = {
    PASS: 'bg-emerald-50 text-emerald-800 border-emerald-200',
    FAIL: 'bg-rose-50 text-rose-800 border-rose-200',
    NOT_APPLICABLE: 'bg-slate-100 text-slate-600 border-slate-200',
    NOT_EVALUATED: 'bg-slate-50 text-slate-500 border-slate-200',
    UNKNOWN: 'bg-amber-50 text-amber-800 border-amber-200',
  };
  return (
    <span
      className={`inline-block rounded border px-1.5 py-0.5 font-mono text-[11px] font-medium ${styles[decision]}`}
    >
      {decision}
    </span>
  );
}
