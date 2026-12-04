import { X } from 'lucide-react';
import type { MonitorSnapshotDto } from '@hassp/protocol';

interface GuideDrawerProps {
  open: boolean;
  onClose: () => void;
  snapshot: MonitorSnapshotDto | null;
}

export function GuideDrawer({ open, onClose, snapshot }: GuideDrawerProps) {
  if (!open) return null;

  const hasTradReq =
    snapshot?.recentRequests.some((r) => r.mode === 'traditional' && r.category === 'bank') ?? false;
  const hasHasspReq =
    snapshot?.recentRequests.some((r) => r.mode === 'hassp' && r.category === 'bank') ?? false;
  const hasCookieCopy =
    snapshot?.labResults.some((l) => l.scenarioId === 'COOKIE_COPY' && l.status === 'PASS') ?? false;
  const isDormantObserved =
    snapshot?.clients.hassp.state === 'DORMANT' || (snapshot?.clients.hassp.recoveryCount ?? 0) > 0;
  const hasRsr =
    snapshot?.latestRotation?.reason === 'RSR_RECOVERY' ||
    (snapshot?.clients.hassp.recoveryCount ?? 0) > 0;
  const hasNegTests =
    (snapshot?.labResults.some((l) => l.scenarioId === 'OLD_GENERATION' && l.status === 'PASS') ??
      false) &&
    (snapshot?.labResults.some((l) => l.scenarioId === 'REPLAY' && l.status === 'PASS') ?? false);

  const steps = [
    {
      num: 1,
      title: 'Traditional bank: Check balance',
      action: 'Switch to Profile A window and click Check balance.',
      done: hasTradReq,
    },
    {
      num: 2,
      title: 'HASSP bank: Check balance',
      action: 'Switch to Profile B window and click Check balance; inspect verified proof checks.',
      done: hasHasspReq,
    },
    {
      num: 3,
      title: 'Cookie-only comparison',
      action: 'Click [Cookie-only comparison] in the console test strip.',
      done: hasCookieCopy,
    },
    {
      num: 4,
      title: 'Idle dormancy demonstration',
      action:
        'Open History in Profile B, then stop interacting until server idle expires (60s default).',
      done: isDormantObserved,
    },
    {
      num: 5,
      title: 'Verify & Resume (RSR)',
      action:
        'Click [Verify & Resume] in Profile B, complete WebAuthn UV, and verify history restores.',
      done: hasRsr,
    },
    {
      num: 6,
      title: 'Old-generation & Replay negative tests',
      action: 'Click [Old-generation test] and [Replay comparison] in the console.',
      done: hasNegTests,
    },
    {
      num: 7,
      title: 'Before/After & comparison summary',
      action: 'Review committed SID/AT/RT/key rotation and unchanged hard expiry.',
      done: hasRsr && hasNegTests,
    },
  ];

  const nextStep = steps.find((s) => !s.done);

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-slate-900/30"
      role="dialog"
      aria-modal="true"
      aria-label="Presenter guide"
    >
      <div className="h-full w-full max-w-md overflow-y-auto border-l border-slate-200 bg-white p-5 shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 pb-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">7-Step Presentation Guide</h2>
            <p className="text-xs text-slate-500">Observed checkpoints from live server state.</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100"
            aria-label="Close guide drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {nextStep && (
          <div className="mt-3 rounded border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-900">
            <span className="font-semibold">Next recommended:</span> Step {nextStep.num} —{' '}
            {nextStep.action}
          </div>
        )}

        <ol className="mt-4 space-y-2.5">
          {steps.map((s) => (
            <li key={s.num} className="rounded border border-slate-200 p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-900">
                  {s.num}. {s.title}
                </span>
                <span
                  className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-medium ${
                    s.done
                      ? 'bg-emerald-50 text-emerald-800 border border-emerald-200'
                      : 'bg-slate-100 text-slate-600 border border-slate-200'
                  }`}
                >
                  {s.done ? 'OBSERVED' : 'PENDING'}
                </span>
              </div>
              <p className="mt-1 text-slate-600">{s.action}</p>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}
