import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, ChevronUp } from 'lucide-react';
import { HasspApiError, HasspClient, type WorkspaceInfo } from '@hassp/client-sdk';
import {
  ALLOWLISTED_DESTINATIONS,
  type AllowlistedHistoryFilter,
  type HasspSessionMetadataDto,
  type TraditionalSessionMetadataDto,
} from '@hassp/protocol';
import { StateBadge } from '../components/StatusBadge.js';
import { formatShortTime, useServerCountdown } from '../hooks/useServerCountdown.js';

type AuthScreenState =
  | 'LOADING'
  | 'UNJOINED'
  | 'CONTROLLER_PROFILE'
  | 'SIGNED_OUT'
  | 'ACTIVE'
  | 'DORMANT'
  | 'LOCKED'
  | 'RECOVERING'
  | 'TERMINATED';

interface BankAccountData {
  accountNumber: string;
  balance: string;
  currency: string;
  displayName: string;
  mode: 'traditional' | 'hassp';
}

interface BankTransaction {
  id: string;
  amount: string;
  direction: 'DEBIT' | 'CREDIT';
  description: string;
  status: string;
  createdAt: string;
}

export function BankPage() {
  const client = useMemo(() => new HasspClient(window.location.origin), []);
  const [workspace, setWorkspace] = useState<WorkspaceInfo | null>(null);
  const [screen, setScreen] = useState<AuthScreenState>('LOADING');
  const [hasspMeta, setHasspMeta] = useState<HasspSessionMetadataDto | null>(null);
  const [tradMeta, setTradMeta] = useState<TraditionalSessionMetadataDto | null>(null);
  const [account, setAccount] = useState<BankAccountData | null>(null);
  const [transactions, setTransactions] = useState<BankTransaction[] | null>(null);
  const [showHistory, setShowHistory] = useState(false);
  const [historyFilter, setHistoryFilter] = useState<AllowlistedHistoryFilter>('all');
  const [showTransfer, setShowTransfer] = useState(false);

  // Forms & feedback
  const [joinCode, setJoinCode] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [stageText, setStageText] = useState<string | null>(null);
  const [lastAction, setLastAction] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Transfer sub-flow
  const [destCode, setDestCode] = useState('DEMO_PAYEE_01');
  const [transferAmount, setTransferAmount] = useState('250.00');
  const [preparedIntent, setPreparedIntent] = useState<{
    intentId: string;
    amount: string;
    destinationLabel: string;
    authorized: boolean;
  } | null>(null);
  const [tradStepUpPwd, setTradStepUpPwd] = useState('');

  const lastActivitySentMsRef = useRef<number>(0);

  const clearProtectedData = useCallback(() => {
    setAccount(null);
    setTransactions(null);
    setPreparedIntent(null);
    setTradStepUpPwd('');
  }, []);

  const syncAuthStatus = useCallback(
    async (ws: WorkspaceInfo) => {
      if (ws.role === 'CONTROLLER' || !ws.mode) {
        setScreen('CONTROLLER_PROFILE');
        return;
      }

      if (ws.mode === 'traditional') {
        try {
          const meta = await client.traditionalSession();
          setTradMeta(meta);
          setScreen('ACTIVE');
        } catch (err) {
          clearProtectedData();
          setTradMeta(null);
          if (err instanceof HasspApiError && err.code === 'CREDENTIAL_EXPIRED') {
            setScreen('TERMINATED');
            setLastAction('Traditional session expired. Sign in again.');
          } else {
            setScreen('SIGNED_OUT');
          }
        }
        return;
      }

      // HASSP mode
      const hasKeys = await client.hasLocalKeys(ws.workspaceId);
      if (!hasKeys) {
        clearProtectedData();
        setHasspMeta(null);
        setScreen('SIGNED_OUT');
        return;
      }

      try {
        const meta = await client.hasspStatus(ws.workspaceId);
        setHasspMeta(meta);
        if (meta.state === 'ACTIVE') {
          setScreen('ACTIVE');
          if (meta.context?.selectedTab === 'history') {
            setShowHistory(true);
            setHistoryFilter(meta.context.historyFilter ?? 'all');
          }
        } else if (meta.state === 'DORMANT') {
          clearProtectedData();
          setScreen('DORMANT');
        } else if (meta.state === 'LOCKED') {
          clearProtectedData();
          setScreen('LOCKED');
        } else if (meta.state === 'RECOVERING') {
          clearProtectedData();
          setScreen('RECOVERING');
        } else {
          clearProtectedData();
          setScreen('TERMINATED');
        }
      } catch (err) {
        clearProtectedData();
        setHasspMeta(null);
        if (err instanceof HasspApiError && err.code === 'SESSION_TERMINATED') {
          setScreen('TERMINATED');
          setLastAction('Session terminated; sign in again.');
        } else {
          setScreen('SIGNED_OUT');
        }
      }
    },
    [client, clearProtectedData],
  );

  const loadWorkspaceAndSession = useCallback(async () => {
    setErrorMsg(null);
    try {
      const ws = await client.getWorkspace();
      setWorkspace(ws);
      client.initTabSync(ws.workspaceId, (msg) => {
        if (msg.type === 'SESSION_ENDED') {
          clearProtectedData();
          setHasspMeta(null);
          setScreen('SIGNED_OUT');
        } else if (msg.type === 'METADATA_UPDATED') {
          void syncAuthStatus(ws);
        }
      });
      await syncAuthStatus(ws);
    } catch (err) {
      clearProtectedData();
      setWorkspace(null);
      if (err instanceof HasspApiError && (err.status === 401 || err.status === 410)) {
        setScreen('UNJOINED');
      } else {
        setErrorMsg('Unable to reach server.');
        setScreen('UNJOINED');
      }
    }
  }, [client, clearProtectedData, syncAuthStatus]);

  useEffect(() => {
    void loadWorkspaceAndSession();
    return () => client.destroy();
  }, [loadWorkspaceAndSession, client]);

  // Explicit user activity throttled (>= 15s) ONLY when ACTIVE in HASSP mode
  useEffect(() => {
    if (screen !== 'ACTIVE' || workspace?.mode !== 'hassp' || !workspace) return;
    const onUserInteract = () => {
      const now = Date.now();
      if (now - lastActivitySentMsRef.current < 15_000) return;
      lastActivitySentMsRef.current = now;
      void client
        .hasspSendActivity(workspace.workspaceId)
        .then((meta) => setHasspMeta(meta))
        .catch(() => void syncAuthStatus(workspace));
    };
    window.addEventListener('pointerdown', onUserInteract);
    window.addEventListener('keydown', onUserInteract);
    return () => {
      window.removeEventListener('pointerdown', onUserInteract);
      window.removeEventListener('keydown', onUserInteract);
    };
  }, [screen, workspace, client, syncAuthStatus]);

  const handleIdleReachedZero = useCallback(() => {
    if (screen !== 'ACTIVE' || !workspace) return;
    clearProtectedData();
    void syncAuthStatus(workspace);
  }, [screen, workspace, clearProtectedData, syncAuthStatus]);

  const idleDeadline =
    workspace?.mode === 'hassp' ? hasspMeta?.idleDeadline : tradMeta?.idleDeadline;
  const absDeadline =
    workspace?.mode === 'hassp' ? hasspMeta?.absoluteExpiresAt : tradMeta?.absoluteExpiresAt;
  const serverNow =
    workspace?.mode === 'hassp' ? hasspMeta?.serverNow : tradMeta?.serverNow;

  const idleCd = useServerCountdown(idleDeadline, serverNow, handleIdleReachedZero);
  const absCd = useServerCountdown(absDeadline, serverNow);
  const recCd = useServerCountdown(hasspMeta?.recoveryDeadline, serverNow);

  const handleJoin = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      await client.joinWorkspace(joinCode.trim());
      setJoinCode('');
      await loadWorkspaceAndSession();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Join failed');
    } finally {
      setBusy(false);
    }
  };

  const handleSignIn = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!workspace?.mode) return;
    setBusy(true);
    setErrorMsg(null);
    setStageText(null);
    try {
      if (workspace.mode === 'traditional') {
        const meta = await client.traditionalLogin(username, password);
        setTradMeta(meta);
        setPassword('');
        setScreen('ACTIVE');
        const acct = await client.getAccount('traditional', workspace.workspaceId);
        setAccount(acct);
        setLastAction('Signed in (Traditional mode).');
      } else {
        const meta = await client.hasspLogin(workspace.workspaceId, username, password, setStageText);
        setHasspMeta(meta);
        setPassword('');
        setScreen('ACTIVE');
        const acct = await client.getAccount('hassp', workspace.workspaceId);
        setAccount(acct);
        setLastAction('Signed in with browser P-256 keys & WebAuthn UV.');
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Sign-in failed');
    } finally {
      setBusy(false);
      setStageText(null);
    }
  };

  const handleCheckBalance = async () => {
    if (!workspace?.mode) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const acct = await client.getAccount(workspace.mode, workspace.workspaceId);
      setAccount(acct);
      if (workspace.mode === 'hassp') {
        const meta = await client.hasspStatus(workspace.workspaceId);
        setHasspMeta(meta);
      } else {
        const meta = await client.traditionalSession();
        setTradMeta(meta);
      }
      setLastAction('Bank request succeeded (balance refreshed).');
    } catch (err) {
      if (err instanceof HasspApiError && (err.status === 401 || err.status === 403 || err.status === 410)) {
        clearProtectedData();
        await syncAuthStatus(workspace);
        setErrorMsg(err.message);
      } else {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to load balance');
      }
    } finally {
      setBusy(false);
    }
  };

  const handleViewHistory = async (nextFilter: AllowlistedHistoryFilter = historyFilter) => {
    if (!workspace?.mode) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      setShowHistory(true);
      setHistoryFilter(nextFilter);
      if (workspace.mode === 'hassp') {
        await client.hasspPutContext(workspace.workspaceId, {
          lastRoute: '/bank/history',
          selectedTab: 'history',
          historyFilter: nextFilter,
        });
        const meta = await client.hasspStatus(workspace.workspaceId);
        setHasspMeta(meta);
      }
      const res = await client.getTransactions(workspace.mode, workspace.workspaceId, 20);
      setTransactions(res.transactions);
      setLastAction('Transaction history loaded.');
    } catch (err) {
      if (err instanceof HasspApiError && (err.status === 401 || err.status === 403 || err.status === 410)) {
        clearProtectedData();
        await syncAuthStatus(workspace);
        setErrorMsg(err.message);
      } else {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to load history');
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRecover = async (kind: 'recovery' | 'unlock') => {
    if (!workspace) return;
    setBusy(true);
    setErrorMsg(null);
    setStageText('Starting verified recovery...');
    try {
      const meta = await client.hasspRecoverOrUnlock(workspace.workspaceId, kind, setStageText);
      setHasspMeta(meta);
      setScreen('ACTIVE');
      const acct = await client.getAccount('hassp', workspace.workspaceId);
      setAccount(acct);
      if (meta.context?.selectedTab === 'history') {
        setShowHistory(true);
        setHistoryFilter(meta.context.historyFilter ?? 'all');
        const txRes = await client.getTransactions('hassp', workspace.workspaceId, 20);
        setTransactions(txRes.transactions);
        setLastAction(`RSR completed (Gen ${meta.generation}): history restored.`);
      } else {
        setLastAction(`RSR completed (Gen ${meta.generation}): fresh credentials issued.`);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Recovery failed');
      await syncAuthStatus(workspace);
    } finally {
      setBusy(false);
      setStageText(null);
    }
  };

  const handleSignOut = async () => {
    if (!workspace?.mode) return;
    setBusy(true);
    try {
      if (workspace.mode === 'traditional') {
        await client.traditionalLogout();
      } else {
        await client.hasspLogout(workspace.workspaceId);
      }
    } finally {
      clearProtectedData();
      setHasspMeta(null);
      setTradMeta(null);
      setScreen('SIGNED_OUT');
      setLastAction('Signed out.');
      setBusy(false);
    }
  };

  const handlePrepareTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!workspace?.mode) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const prep = await client.prepareTransfer(workspace.mode, workspace.workspaceId, {
        destinationCode: destCode,
        amount: transferAmount.trim(),
        idempotencyKey: crypto.randomUUID(),
      });
      setPreparedIntent({
        intentId: prep.intentId,
        amount: prep.amount,
        destinationLabel: prep.destinationLabel,
        authorized: false,
      });
      setLastAction('Transfer prepared; step-up verification required.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Transfer prepare failed');
    } finally {
      setBusy(false);
    }
  };

  const handleStepUpAuthorize = async () => {
    if (!workspace?.mode || !preparedIntent) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      if (workspace.mode === 'traditional') {
        await client.traditionalStepUp(preparedIntent.intentId, tradStepUpPwd);
        setTradStepUpPwd('');
      } else {
        const res = await client.hasspStepUp(
          workspace.workspaceId,
          preparedIntent.intentId,
          setStageText,
        );
        setHasspMeta(res.session);
      }
      setPreparedIntent({ ...preparedIntent, authorized: true });
      setLastAction('Step-up verified; click Confirm Transfer to execute.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Step-up verification failed');
    } finally {
      setBusy(false);
      setStageText(null);
    }
  };

  const handleConfirmTransfer = async () => {
    if (!workspace?.mode || !preparedIntent?.authorized) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await client.confirmTransfer(
        workspace.mode,
        workspace.workspaceId,
        preparedIntent.intentId,
      );
      setPreparedIntent(null);
      setAccount((prev) => (prev ? { ...prev, balance: res.balanceAfter } : prev));
      const txRes = await client.getTransactions(workspace.mode, workspace.workspaceId, 20);
      setTransactions(txRes.transactions);
      setLastAction(`Transfer of ₹${res.amount} to ${res.destinationLabel} completed.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Transfer confirm failed');
    } finally {
      setBusy(false);
    }
  };

  const visibleTransactions = (transactions ?? []).filter(
    (t) => historyFilter === 'all' || t.direction === historyFilter,
  );

  return (
    <div className="min-h-screen bg-slate-100 text-slate-900">
      <header className="border-b border-slate-200 bg-white px-4 py-3">
        <div className="mx-auto flex max-w-2xl flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-bold tracking-tight text-slate-900">DEMO BANK</span>
              {workspace?.mode && (
                <span className="rounded border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] font-semibold uppercase">
                  {workspace.mode === 'hassp' ? 'HASSP MODE' : 'TRADITIONAL MODE'}
                </span>
              )}
              <StateBadge state={screen} />
            </div>
            <p className="text-[11px] text-slate-500">Educational simulation — no real money</p>
          </div>

          {(screen === 'ACTIVE' || screen === 'DORMANT' || screen === 'LOCKED') && (
            <button
              type="button"
              disabled={busy}
              onClick={handleSignOut}
              className="rounded border border-slate-300 bg-white px-3 py-1 text-xs font-medium text-slate-800 hover:bg-slate-50"
            >
              Sign out
            </button>
          )}
        </div>

        {(screen === 'ACTIVE' || screen === 'DORMANT' || screen === 'LOCKED') && (
          <div className="mx-auto mt-2 flex max-w-2xl flex-wrap gap-4 border-t border-slate-100 pt-2 font-mono text-xs text-slate-600">
            <span>
              Session idle: <strong className="text-slate-900">{idleCd.text}</strong>
            </span>
            <span>
              Hard expiry: <strong className="text-slate-900">{absCd.text}</strong>
            </span>
            {workspace?.mode === 'hassp' && hasspMeta && (
              <span>
                Gen: <strong className="text-slate-900">{hasspMeta.generation}</strong>
              </span>
            )}
          </div>
        )}
      </header>

      <main className="mx-auto max-w-2xl space-y-4 p-4">
        {errorMsg && (
          <div className="rounded border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-800">
            {errorMsg}
          </div>
        )}

        {screen === 'LOADING' && (
          <div className="rounded border border-slate-200 bg-white p-6 text-center text-xs text-slate-500">
            Checking workspace and session status...
          </div>
        )}

        {screen === 'CONTROLLER_PROFILE' && (
          <div className="rounded border border-amber-200 bg-amber-50 p-5 text-xs text-amber-900">
            <h1 className="text-sm font-semibold">Controller Profile Cannot Sign In to Bank</h1>
            <p className="mt-1">
              This browser profile holds Controller C membership. Open <span className="font-mono">/bank</span>{' '}
              in a separate browser profile and join with code A or B from Setup Clients.
            </p>
            <Link
              to="/console"
              className="mt-3 inline-block rounded bg-slate-900 px-3 py-1.5 font-medium text-white"
            >
              Return to Server Console
            </Link>
          </div>
        )}

        {screen === 'UNJOINED' && (
          <form onSubmit={handleJoin} className="space-y-3 rounded border border-slate-200 bg-white p-5">
            <h1 className="text-base font-semibold">Join Demo Workspace</h1>
            <p className="text-xs text-slate-600">
              Generate a one-time join code (A or B) in the Server Console Setup drawer and paste it
              here.
            </p>
            <div>
              <label className="block text-xs font-medium text-slate-700" htmlFor="join-code">
                One-time join code
              </label>
              <input
                id="join-code"
                type="text"
                required
                value={joinCode}
                onChange={(e) => setJoinCode(e.target.value)}
                placeholder="HJOIN-..."
                className="mt-1 w-full rounded border border-slate-300 px-3 py-2 font-mono text-xs"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="rounded bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {busy ? 'Joining...' : 'Join Workspace'}
            </button>
          </form>
        )}

        {(screen === 'SIGNED_OUT' || screen === 'TERMINATED') && workspace?.mode && (
          <form
            onSubmit={handleSignIn}
            className="space-y-3 rounded border border-slate-200 bg-white p-5"
          >
            <div className="flex items-center justify-between">
              <h1 className="text-base font-semibold">
                Sign in ({workspace.mode === 'hassp' ? 'Profile B · HASSP' : 'Profile A · Traditional'})
              </h1>
              <span className="font-mono text-[11px] text-slate-500">
                Workspace {workspace.label}
              </span>
            </div>

            {screen === 'TERMINATED' && (
              <div className="rounded border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900">
                Your previous session has ended or expired. Full sign-in is required.
              </div>
            )}

            {workspace.mode === 'hassp' && (
              <p className="text-xs text-slate-600">
                HASSP verifies your password, generates non-exportable P-256 browser keys, and
                requires a WebAuthn authenticator prompt (User Verification).
              </p>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-700" htmlFor="bank-user">
                Demo username
              </label>
              <input
                id="bank-user"
                type="text"
                required
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder={workspace.mode === 'hassp' ? 'bob_hassp' : 'alice_trad'}
                className="mt-1 w-full rounded border border-slate-300 px-3 py-2 text-xs"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700" htmlFor="bank-pass">
                Demo password
              </label>
              <input
                id="bank-pass"
                type="password"
                required
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="mt-1 w-full rounded border border-slate-300 px-3 py-2 text-xs"
              />
            </div>

            {stageText && (
              <div className="rounded border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-900">
                {stageText}
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="rounded bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
            >
              {busy ? 'Signing in...' : 'Sign in'}
            </button>
          </form>
        )}

        {(screen === 'DORMANT' || screen === 'LOCKED' || screen === 'RECOVERING') && (
          <section className="space-y-4 rounded border border-amber-300 bg-white p-5">
            <div>
              <h1 className="text-base font-semibold text-slate-900">
                {screen === 'LOCKED' ? 'SESSION LOCKED — HASSP' : 'SESSION PAUSED — HASSP'}
              </h1>
              <p className="mt-1 text-xs text-slate-600">
                Your banking data is hidden. Verify your identity to resume this session with newly
                rotated credentials.
              </p>
            </div>

            <div className="flex flex-wrap gap-6 rounded bg-slate-50 p-3 font-mono text-xs">
              <span>
                Recovery available: <strong>{recCd.text}</strong>
              </span>
              <span>
                Hard expiry: <strong>{absCd.text}</strong>
              </span>
            </div>

            {stageText && (
              <div className="rounded border border-sky-200 bg-sky-50 px-3 py-2 text-xs text-sky-900">
                {stageText}
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleRecover(screen === 'LOCKED' ? 'unlock' : 'recovery')}
                className="rounded bg-slate-900 px-4 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {busy
                  ? 'Verifying...'
                  : screen === 'LOCKED'
                    ? 'Verify & Unlock'
                    : 'Verify & Resume'}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={handleSignOut}
                className="rounded border border-slate-300 bg-white px-4 py-2 text-xs font-medium text-slate-700 hover:bg-slate-50"
              >
                End session
              </button>
            </div>
          </section>
        )}

        {screen === 'ACTIVE' && (
          <section className="space-y-4">
            <div className="rounded border border-slate-200 bg-white p-5">
              <div className="text-xs text-slate-500">
                Hello, {account?.displayName ?? (workspace?.mode === 'hassp' ? 'Bob (HASSP)' : 'Alice (Traditional)')}
                {account ? ` · Account ${account.accountNumber}` : ''}
              </div>
              <div className="mt-2">
                <div className="text-xs text-slate-500">Available balance</div>
                <div className="mt-0.5 font-mono text-2xl font-bold text-slate-900">
                  {account ? `₹ ${account.balance}` : 'Click Check balance to load'}
                </div>
              </div>

              <div className="mt-4 flex flex-wrap gap-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={handleCheckBalance}
                  className="rounded bg-slate-900 px-3.5 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                >
                  Check balance
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void handleViewHistory(historyFilter)}
                  className="rounded border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50"
                >
                  View history
                </button>
                <button
                  type="button"
                  onClick={() => setShowTransfer((v) => !v)}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50"
                >
                  <span>Transfer</span>
                  {showTransfer ? (
                    <ChevronUp className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronDown className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
            </div>

            {showHistory && (
              <div className="rounded border border-slate-200 bg-white p-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-2">
                  <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-700">
                    Recent Transactions (Simulated)
                  </h2>
                  <div className="flex gap-1 text-[11px]">
                    {(['all', 'DEBIT', 'CREDIT'] as const).map((f) => (
                      <button
                        key={f}
                        type="button"
                        onClick={() => void handleViewHistory(f)}
                        className={`rounded border px-2 py-0.5 ${
                          historyFilter === f
                            ? 'border-slate-900 bg-slate-900 text-white'
                            : 'border-slate-200 bg-slate-50 text-slate-700'
                        }`}
                      >
                        {f}
                      </button>
                    ))}
                  </div>
                </div>

                {transactions === null ? (
                  <p className="py-4 text-center text-xs text-slate-500">
                    Loading authorized transactions...
                  </p>
                ) : visibleTransactions.length === 0 ? (
                  <p className="py-4 text-center text-xs text-slate-500">No matching transactions.</p>
                ) : (
                  <ul className="mt-2 divide-y divide-slate-100 text-xs">
                    {visibleTransactions.map((tx) => (
                      <li key={tx.id} className="flex items-center justify-between py-2">
                        <div>
                          <div className="font-medium text-slate-900">{tx.description}</div>
                          <div className="font-mono text-[10px] text-slate-500">
                            {formatShortTime(tx.createdAt)} · {tx.status}
                          </div>
                        </div>
                        <span
                          className={`font-mono font-semibold ${
                            tx.direction === 'CREDIT' ? 'text-emerald-700' : 'text-slate-900'
                          }`}
                        >
                          {tx.direction === 'CREDIT' ? '+' : '-'}₹{tx.amount}
                        </span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            {showTransfer && (
              <div className="space-y-3 rounded border border-slate-200 bg-white p-4 text-xs">
                <h2 className="font-semibold uppercase tracking-wide text-slate-700">
                  Dummy Transfer (Operation-Bound Step-Up)
                </h2>

                {!preparedIntent ? (
                  <form onSubmit={handlePrepareTransfer} className="space-y-3">
                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <div>
                        <label className="block font-medium text-slate-700" htmlFor="dest-code">
                          Allowlisted Payee
                        </label>
                        <select
                          id="dest-code"
                          value={destCode}
                          onChange={(e) => setDestCode(e.target.value)}
                          className="mt-1 w-full rounded border border-slate-300 px-2.5 py-1.5"
                        >
                          {Object.entries(ALLOWLISTED_DESTINATIONS).map(([code, label]) => (
                            <option key={code} value={code}>
                              {label} ({code})
                            </option>
                          ))}
                        </select>
                      </div>
                      <div>
                        <label className="block font-medium text-slate-700" htmlFor="tx-amount">
                          Amount (INR, max 10000.00)
                        </label>
                        <input
                          id="tx-amount"
                          type="text"
                          required
                          value={transferAmount}
                          onChange={(e) => setTransferAmount(e.target.value)}
                          className="mt-1 w-full rounded border border-slate-300 px-2.5 py-1.5 font-mono"
                        />
                      </div>
                    </div>
                    <button
                      type="submit"
                      disabled={busy}
                      className="rounded bg-slate-900 px-3.5 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                    >
                      Prepare Transfer
                    </button>
                  </form>
                ) : (
                  <div className="space-y-3 rounded border border-slate-200 bg-slate-50 p-3">
                    <div>
                      Intent <span className="font-mono">{preparedIntent.intentId.slice(0, 8)}</span>: ₹
                      <strong>{preparedIntent.amount}</strong> to{' '}
                      <strong>{preparedIntent.destinationLabel}</strong>
                    </div>

                    {!preparedIntent.authorized ? (
                      <div className="space-y-2">
                        {workspace?.mode === 'traditional' && (
                          <input
                            type="password"
                            placeholder="Re-enter password to authorize"
                            value={tradStepUpPwd}
                            onChange={(e) => setTradStepUpPwd(e.target.value)}
                            className="w-full rounded border border-slate-300 bg-white px-2.5 py-1.5"
                          />
                        )}
                        {stageText && (
                          <div className="text-sky-800">{stageText}</div>
                        )}
                        <div className="flex gap-2">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={handleStepUpAuthorize}
                            className="rounded bg-slate-900 px-3 py-1.5 font-medium text-white hover:bg-slate-800 disabled:opacity-50"
                          >
                            {workspace?.mode === 'hassp'
                              ? 'Verify Identity (WebAuthn UV + Rotate)'
                              : 'Verify Password'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setPreparedIntent(null)}
                            className="rounded border border-slate-300 bg-white px-3 py-1.5"
                          >
                            Cancel
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={handleConfirmTransfer}
                          className="rounded bg-emerald-700 px-3.5 py-1.5 font-medium text-white hover:bg-emerald-800 disabled:opacity-50"
                        >
                          Confirm Transfer
                        </button>
                        <span className="text-[11px] text-emerald-800">
                          One-use grant bound to current generation.
                        </span>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}

            {lastAction && (
              <div className="rounded border border-slate-200 bg-white px-3 py-2 text-xs text-slate-600">
                Last action: <span className="font-medium text-slate-900">{lastAction}</span>
              </div>
            )}
          </section>
        )}
      </main>
    </div>
  );
}
