import type { MonitorClientViewDto, RotationComparisonDto } from '@hassp/protocol';
import { StateBadge } from '../../components/StatusBadge.js';
import { formatShortTime } from '../../hooks/useServerCountdown.js';

export function SessionCookieCard({ client }: { client: MonitorClientViewDto | null }) {
  if (!client) {
    return (
      <div className="rounded border border-slate-200 bg-white p-3 text-xs text-slate-500">
        Create or load a workspace to inspect session &amp; cookie metadata.
      </div>
    );
  }

  return (
    <div className="rounded border border-slate-200 bg-white p-3 text-xs">
      <div className="flex items-center justify-between border-b border-slate-100 pb-2">
        <h2 className="font-semibold uppercase tracking-wide text-slate-700">
          Session &amp; Cookies ({client.mode === 'hassp' ? 'HASSP B' : 'Traditional A'})
        </h2>
        <StateBadge state={client.state} />
      </div>

      <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[11px]">
        <dt className="text-slate-500">SID fingerprint</dt>
        <dd className="font-mono text-slate-900">{client.sidFingerprint ?? 'N/A'}</dd>

        {client.mode === 'hassp' && (
          <>
            <dt className="text-slate-500">Family / Gen</dt>
            <dd className="font-mono text-slate-900">
              {client.familyFingerprint ?? '—'} · Gen {client.generation ?? '—'}
            </dd>
            <dt className="text-slate-500">Session pub key fp</dt>
            <dd className="font-mono text-slate-900">{client.sessionKeyFingerprint ?? '—'}</dd>
            <dt className="text-slate-500">Device pub key fp</dt>
            <dd className="font-mono text-slate-900">{client.deviceKeyFingerprint ?? '—'}</dd>
            <dt className="text-slate-500">WebAuthn UV</dt>
            <dd className="text-slate-900">
              {client.webauthnEnrolled
                ? `Enrolled (verified ${formatShortTime(client.webauthnLastVerifiedAt)})`
                : 'Not enrolled'}
            </dd>
            <dt className="text-slate-500">Risk / Recoveries</dt>
            <dd className="font-mono text-slate-900">
              {client.riskLevel ?? 'N/A'} ({client.riskScore ?? 0}) · {client.recoveryCount ?? 0}x
            </dd>
          </>
        )}

        <dt className="text-slate-500">Last activity</dt>
        <dd className="font-mono text-slate-900">{formatShortTime(client.lastActivityAt)}</dd>
      </dl>

      <div className="mt-3 space-y-1.5 border-t border-slate-100 pt-2">
        <div className="text-[11px] font-semibold text-slate-700">
          Credentials &amp; Server Issuance Policy
        </div>
        {client.credentials.length === 0 ? (
          <p className="text-[11px] text-slate-500">No active credentials issued yet.</p>
        ) : (
          client.credentials.map((c) => (
            <div
              key={c.cookieName}
              className="rounded border border-slate-100 bg-slate-50 px-2 py-1.5 text-[11px]"
            >
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold text-slate-800">{c.cookieName}</span>
                <StateBadge state={c.status} />
              </div>
              <div className="mt-1 flex flex-wrap justify-between gap-2 font-mono text-[10px] text-slate-600">
                <span>
                  {client.mode === 'hassp'
                    ? c.cookieName.includes('-AT')
                      ? `HASSP1.A.[redacted] (${c.fingerprint ?? '—'})`
                      : `HASSP1.R.[redacted] (${c.fingerprint ?? '—'})`
                    : `Opaque.[redacted] (${c.fingerprint ?? '—'})`}
                </span>
                <span>exp {formatShortTime(c.expiresAt)}</span>
              </div>
              {c.issuancePolicy && (
                <div className="mt-0.5 text-[10px] text-slate-500">
                  Server issuance policy: Secure; HttpOnly; SameSite={c.issuancePolicy.sameSite};
                  Path={c.issuancePolicy.path}
                </div>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export function RotationCard({ rotation }: { rotation: RotationComparisonDto | null }) {
  if (!rotation) {
    return (
      <div className="rounded border border-slate-200 bg-white p-3 text-xs">
        <div className="border-b border-slate-100 pb-2 font-semibold uppercase tracking-wide text-slate-700">
          Recovery / Rotation (Before vs After)
        </div>
        <p className="py-8 text-center text-xs text-slate-500">
          No committed HASSP rotation recorded yet. Trigger idle recovery or step-up in Profile B.
        </p>
      </div>
    );
  }

  const isFullRst = rotation.reason !== 'AT_RENEWAL';
  const rows = [
    {
      label: 'Generation',
      before: String(rotation.before.generation ?? '—'),
      after: String(rotation.after.generation ?? '—'),
      note: isFullRst ? 'Incremented' : 'Unchanged (AT-only)',
    },
    {
      label: 'SID fp',
      before: rotation.before.sidFingerprint ?? '—',
      after: rotation.after.sidFingerprint ?? '—',
      note: rotation.before.sidFingerprint !== rotation.after.sidFingerprint ? 'Changed' : 'Unchanged',
    },
    {
      label: 'AT CID',
      before: rotation.before.accessCid?.slice(0, 8) ?? '—',
      after: rotation.after.accessCid?.slice(0, 8) ?? '—',
      note: rotation.before.accessCid !== rotation.after.accessCid ? 'Changed' : 'Unchanged',
    },
    {
      label: 'RT CID',
      before: rotation.before.recoveryCid?.slice(0, 8) ?? '—',
      after: rotation.after.recoveryCid?.slice(0, 8) ?? '—',
      note: rotation.before.recoveryCid !== rotation.after.recoveryCid ? 'Changed' : 'Unchanged',
    },
    {
      label: 'Session key fp',
      before: rotation.before.sessionKeyFingerprint ?? '—',
      after: rotation.after.sessionKeyFingerprint ?? '—',
      note:
        rotation.before.sessionKeyFingerprint !== rotation.after.sessionKeyFingerprint
          ? 'Changed'
          : 'Unchanged',
    },
    {
      label: 'Device key fp',
      before: rotation.before.deviceKeyFingerprint ?? '—',
      after: rotation.after.deviceKeyFingerprint ?? '—',
      note: rotation.deviceKeyUnchanged ? 'Unchanged' : 'UNEXPECTED CHANGE',
    },
    {
      label: 'Hard expiry',
      before: formatShortTime(rotation.before.absoluteExpiresAt),
      after: formatShortTime(rotation.after.absoluteExpiresAt),
      note: rotation.hardExpiryUnchanged ? 'Unchanged' : 'UNEXPECTED CHANGE',
    },
    {
      label: 'Safe context',
      before: rotation.before.contextRoute ?? '—',
      after: rotation.after.contextRoute ?? '—',
      note: 'Restored',
    },
  ];

  return (
    <div className="rounded border border-slate-200 bg-white p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
        <h2 className="font-semibold uppercase tracking-wide text-slate-700">
          {isFullRst ? 'Full RSR Rotation Committed' : 'AT-Only Renewal Committed'}
        </h2>
        <span className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[10px]">
          {rotation.reason} · {formatShortTime(rotation.committedAt)}
        </span>
      </div>

      <div className="mt-2 overflow-x-auto">
        <table className="w-full text-left text-[11px]">
          <thead>
            <tr className="border-b border-slate-200 text-slate-500">
              <th className="py-1 font-medium">Field</th>
              <th className="py-1 font-medium">Before</th>
              <th className="py-1 font-medium">After</th>
              <th className="py-1 font-medium">Evidence</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.label} className="border-b border-slate-100 last:border-b-0">
                <td className="py-1 text-slate-600">{r.label}</td>
                <td className="py-1 font-mono text-slate-700">{r.before}</td>
                <td className="py-1 font-mono font-semibold text-slate-900">{r.after}</td>
                <td className="py-1 text-[10px] text-slate-600">{r.note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-2 flex flex-wrap gap-2 border-t border-slate-100 pt-2 text-[11px]">
        <span
          className={`rounded border px-2 py-0.5 font-medium ${
            rotation.oldGenerationRevoked
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-slate-200 bg-slate-50 text-slate-700'
          }`}
        >
          {rotation.oldGenerationRevoked
            ? 'DB Evidence: Old generation REVOKED'
            : 'AT-only: Current generation active'}
        </span>
        <span
          className={`rounded border px-2 py-0.5 font-medium ${
            rotation.hardExpiryUnchanged
              ? 'border-emerald-200 bg-emerald-50 text-emerald-800'
              : 'border-rose-200 bg-rose-50 text-rose-800'
          }`}
        >
          {rotation.hardExpiryUnchanged ? 'Hard expiry preserved' : 'ERROR: Hard expiry changed'}
        </span>
      </div>
    </div>
  );
}
