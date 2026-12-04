import { useState } from 'react';
import { Check, Copy, Eye, EyeOff, KeyRound, X } from 'lucide-react';
import type { MonitorSnapshotDto } from '@hassp/protocol';
import type { HasspClient } from '@hassp/client-sdk';

export interface EphemeralWorkspaceCredentials {
  traditional: { username: string; password: string };
  hassp: { username: string; password: string };
}

interface SetupDrawerProps {
  open: boolean;
  onClose: () => void;
  client: HasspClient;
  snapshot: MonitorSnapshotDto | null;
  dbReady: boolean;
  ephemeralCreds: EphemeralWorkspaceCredentials | null;
  onWorkspaceCreated: (creds: EphemeralWorkspaceCredentials) => void;
}

export function SetupDrawer({
  open,
  onClose,
  client,
  snapshot,
  dbReady,
  ephemeralCreds,
  onWorkspaceCreated,
}: SetupDrawerProps) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showPasswords, setShowPasswords] = useState(false);
  const [grantA, setGrantA] = useState<{ code: string; expiresAt: string } | null>(null);
  const [grantB, setGrantB] = useState<{ code: string; expiresAt: string } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  if (!open) return null;

  const bankUrl = `${window.location.origin}/bank`;

  const copyText = async (label: string, val: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedKey(label);
      setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      setError('Clipboard write failed; copy manually');
    }
  };

  const handleCreateWorkspace = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await client.createWorkspace();
      onWorkspaceCreated(res.credentials);
      setGrantA(null);
      setGrantB(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create workspace');
    } finally {
      setBusy(false);
    }
  };

  const handleIssueGrant = async (label: 'A' | 'B') => {
    setBusy(true);
    setError(null);
    try {
      const grant = await client.createJoinGrant(label);
      if (label === 'A') setGrantA({ code: grant.code, expiresAt: grant.expiresAt });
      else setGrantB({ code: grant.code, expiresAt: grant.expiresAt });
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to issue join grant ${label}`);
    } finally {
      setBusy(false);
    }
  };

  const tradJoined = snapshot?.clients.traditional.joined ?? false;
  const tradActive = snapshot?.clients.traditional.authenticated ?? false;
  const hasspJoined = snapshot?.clients.hassp.joined ?? false;
  const hasspActive = snapshot?.clients.hassp.authenticated ?? false;
  const webauthnReady = snapshot?.clients.hassp.webauthnEnrolled ?? false;

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-slate-900/30"
      role="dialog"
      aria-modal="true"
      aria-label="Client setup"
    >
      <div className="h-full w-full max-w-lg overflow-y-auto border-l border-slate-200 bg-white p-5 shadow-xl">
        <div className="flex items-center justify-between border-b border-slate-200 pb-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">Setup Clients & Workspace</h2>
            <p className="text-xs text-slate-500">
              One-time preparation across three isolated browser profiles (C, A, B).
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100"
            aria-label="Close setup drawer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {error && (
          <div className="mt-3 rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
            {error}
          </div>
        )}

        {/* Readiness checklist */}
        <section className="mt-4 rounded border border-slate-200 bg-slate-50 p-3">
          <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-600">
            Observed Readiness
          </h3>
          <ul className="mt-2 space-y-1.5 text-xs">
            <li className="flex items-center justify-between">
              <span>Server &amp; PostgreSQL ready</span>
              <span className={dbReady ? 'font-medium text-emerald-700' : 'font-medium text-rose-700'}>
                {dbReady ? 'READY' : 'UNAVAILABLE'}
              </span>
            </li>
            <li className="flex items-center justify-between">
              <span>Demo workspace active</span>
              <span className={snapshot ? 'font-medium text-emerald-700' : 'text-slate-500'}>
                {snapshot ? snapshot.workspace.label : 'NOT CREATED'}
              </span>
            </li>
            <li className="flex items-center justify-between">
              <span>Profile A (Traditional)</span>
              <span className="font-medium text-slate-800">
                {tradActive ? 'Joined & ACTIVE' : tradJoined ? 'Joined (sign in pending)' : 'Not joined'}
              </span>
            </li>
            <li className="flex items-center justify-between">
              <span>Profile B (HASSP)</span>
              <span className="font-medium text-slate-800">
                {hasspActive
                  ? 'Joined & ACTIVE'
                  : hasspJoined
                    ? 'Joined (sign in pending)'
                    : 'Not joined'}
              </span>
            </li>
            <li className="flex items-center justify-between">
              <span>Profile B WebAuthn enrolled</span>
              <span className={webauthnReady ? 'font-medium text-emerald-700' : 'text-slate-500'}>
                {webauthnReady ? 'VERIFIED' : 'Pending first HASSP login'}
              </span>
            </li>
          </ul>
        </section>

        {/* Step 1: Workspace bootstrap */}
        <section className="mt-4 space-y-2 border-t border-slate-200 pt-4">
          <h3 className="text-sm font-semibold text-slate-900">1. Demo Workspace</h3>
          {!snapshot ? (
            <button
              type="button"
              disabled={busy || !dbReady}
              onClick={handleCreateWorkspace}
              className="rounded bg-slate-900 px-3 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {busy ? 'Creating workspace...' : 'Create Demo Workspace'}
            </button>
          ) : (
            <p className="text-xs text-slate-600">
              Active workspace <span className="font-mono font-medium">{snapshot.workspace.label}</span>{' '}
              (expires {new Date(snapshot.workspace.expiresAt).toLocaleString()}).
            </p>
          )}
        </section>

        {/* Step 2: One-time dummy credentials */}
        {snapshot && (
          <section className="mt-4 space-y-2 border-t border-slate-200 pt-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-slate-900">2. Ephemeral Demo Credentials</h3>
              {ephemeralCreds && (
                <button
                  type="button"
                  onClick={() => setShowPasswords((v) => !v)}
                  className="inline-flex items-center gap-1 rounded border border-slate-200 px-2 py-1 text-xs text-slate-700 hover:bg-slate-50"
                >
                  {showPasswords ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                  {showPasswords ? 'Hide' : 'Reveal once'}
                </button>
              )}
            </div>
            {ephemeralCreds ? (
              <div className="space-y-2 rounded border border-slate-200 bg-slate-50 p-3 text-xs">
                <p className="text-[11px] text-slate-500">
                  Generated randomly at workspace creation and never persisted in plaintext or logs.
                </p>
                {(['traditional', 'hassp'] as const).map((mode) => {
                  const cred = ephemeralCreds[mode];
                  return (
                    <div key={mode} className="flex items-center justify-between border-t border-slate-200 pt-2">
                      <div>
                        <span className="font-semibold uppercase text-slate-700">{mode}:</span>{' '}
                        <span className="font-mono">{cred.username}</span> /{' '}
                        <span className="font-mono">
                          {showPasswords ? cred.password : '••••••••••••'}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => copyText(mode, cred.password)}
                        className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-0.5 text-[11px] hover:bg-slate-100"
                      >
                        {copiedKey === mode ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                        Copy pwd
                      </button>
                    </div>
                  );
                })}
              </div>
            ) : (
              <p className="text-xs text-slate-500">
                Credentials were only shown at creation/reset. Use Reset Demo if lost.
              </p>
            )}
          </section>
        )}

        {/* Step 3: Single-use join grants */}
        {snapshot && (
          <section className="mt-4 space-y-3 border-t border-slate-200 pt-4">
            <h3 className="text-sm font-semibold text-slate-900">
              3. Join Separate Browser Profiles (A &amp; B)
            </h3>
            <p className="text-xs text-slate-600">
              Open <span className="font-mono font-medium">{bankUrl}</span> in two{' '}
              <strong>separate Chrome/Edge browser profiles</strong> (not ordinary tabs in this
              controller profile). Paste each one-time join code below.
            </p>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="rounded border border-slate-200 p-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold">Profile A (Traditional)</span>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleIssueGrant('A')}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
                  >
                    <KeyRound className="h-3 w-3" />
                    Generate code A
                  </button>
                </div>
                {grantA && (
                  <div className="mt-2 space-y-1">
                    <div className="break-all rounded bg-slate-100 p-1.5 font-mono text-[11px]">
                      {grantA.code}
                    </div>
                    <button
                      type="button"
                      onClick={() => copyText('grantA', grantA.code)}
                      className="text-[11px] font-medium text-slate-700 underline"
                    >
                      {copiedKey === 'grantA' ? 'Copied!' : 'Copy code A'}
                    </button>
                  </div>
                )}
              </div>

              <div className="rounded border border-slate-200 p-3">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-semibold">Profile B (HASSP)</span>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleIssueGrant('B')}
                    className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-2 py-1 text-xs font-medium hover:bg-slate-50 disabled:opacity-50"
                  >
                    <KeyRound className="h-3 w-3" />
                    Generate code B
                  </button>
                </div>
                {grantB && (
                  <div className="mt-2 space-y-1">
                    <div className="break-all rounded bg-slate-100 p-1.5 font-mono text-[11px]">
                      {grantB.code}
                    </div>
                    <button
                      type="button"
                      onClick={() => copyText('grantB', grantB.code)}
                      className="text-[11px] font-medium text-slate-700 underline"
                    >
                      {copiedKey === 'grantB' ? 'Copied!' : 'Copy code B'}
                    </button>
                  </div>
                )}
              </div>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
