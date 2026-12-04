-- HASSP Initial PostgreSQL Schema (18 tables + constraints + triggers)
-- Follows docs/04-database.md normative design

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Workspaces
CREATE TABLE workspaces (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  label text NOT NULL,
  is_lab_fixture boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  status text NOT NULL CHECK (status IN ('ACTIVE', 'EXPIRED', 'REVOKED')),
  reset_at timestamptz NULL,
  CONSTRAINT workspaces_expires_after_created CHECK (expires_at > created_at)
);

CREATE INDEX idx_workspaces_expires_at ON workspaces (expires_at);
CREATE INDEX idx_workspaces_status ON workspaces (status);

-- 2. Users (scoped to workspace)
CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  username text NOT NULL,
  password_hash text NOT NULL,
  display_name text NOT NULL,
  mode text NOT NULL CHECK (mode IN ('TRADITIONAL', 'HASSP')),
  status text NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
  webauthn_user_handle bytea NOT NULL CHECK (octet_length(webauthn_user_handle) = 32),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_users_workspace_id UNIQUE (workspace_id, id),
  CONSTRAINT uq_users_workspace_username UNIQUE (workspace_id, username),
  CONSTRAINT uq_users_workspace_handle UNIQUE (workspace_id, webauthn_user_handle)
);

-- 3. Workspace members
CREATE TABLE workspace_members (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  role text NOT NULL CHECK (role IN ('CONTROLLER', 'MEMBER')),
  label text NOT NULL CHECK (label IN ('A', 'B', 'C')),
  assigned_user_id uuid NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz NULL,
  CONSTRAINT uq_workspace_members_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT fk_workspace_members_user FOREIGN KEY (workspace_id, assigned_user_id)
    REFERENCES users(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT chk_workspace_members_role_user CHECK (
    (role = 'CONTROLLER' AND label = 'C' AND assigned_user_id IS NULL) OR
    (role = 'MEMBER' AND label IN ('A', 'B') AND assigned_user_id IS NOT NULL)
  )
);

CREATE UNIQUE INDEX uq_active_controller_per_workspace
  ON workspace_members (workspace_id)
  WHERE role = 'CONTROLLER' AND revoked_at IS NULL;

CREATE INDEX idx_workspace_members_ws_expires ON workspace_members (workspace_id, expires_at);

-- 4. Workspace join grants
CREATE TABLE workspace_join_grants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  code_hash bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
  label text NOT NULL CHECK (label IN ('A', 'B')),
  issued_by_member_id uuid NOT NULL,
  assigned_user_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NULL,
  CONSTRAINT fk_join_grants_issuer FOREIGN KEY (workspace_id, issued_by_member_id)
    REFERENCES workspace_members(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_join_grants_user FOREIGN KEY (workspace_id, assigned_user_id)
    REFERENCES users(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_join_grants_ws_expires ON workspace_join_grants (workspace_id, expires_at);

-- 5. Dummy bank accounts
CREATE TABLE accounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  account_number text NOT NULL,
  balance numeric(15, 2) NOT NULL CHECK (balance >= 0),
  currency char(3) NOT NULL DEFAULT 'INR' CHECK (currency = 'INR'),
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_accounts_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT uq_accounts_ws_number UNIQUE (workspace_id, account_number),
  CONSTRAINT fk_accounts_user FOREIGN KEY (workspace_id, user_id)
    REFERENCES users(workspace_id, id) ON DELETE CASCADE
);

-- 6. Devices (browser P-256 identity keys)
CREATE TABLE devices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  public_key jsonb NOT NULL,
  key_fingerprint bytea NOT NULL CHECK (octet_length(key_fingerprint) = 32),
  label text NOT NULL,
  status text NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
  registered_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz NULL,
  CONSTRAINT uq_devices_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT uq_devices_user_fp UNIQUE (workspace_id, user_id, key_fingerprint),
  CONSTRAINT fk_devices_user FOREIGN KEY (workspace_id, user_id)
    REFERENCES users(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_devices_status ON devices (workspace_id, user_id, status);

-- 7. WebAuthn authenticators
CREATE TABLE authenticators (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  credential_id bytea NOT NULL,
  public_key bytea NOT NULL,
  signature_counter bigint NOT NULL CHECK (signature_counter >= 0),
  transports jsonb NOT NULL DEFAULT '[]'::jsonb,
  backup_eligible boolean NOT NULL DEFAULT false,
  backup_state boolean NOT NULL DEFAULT false,
  status text NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_verified_at timestamptz NULL,
  revoked_at timestamptz NULL,
  CONSTRAINT uq_authenticators_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT uq_authenticators_ws_cred UNIQUE (workspace_id, credential_id),
  CONSTRAINT fk_authenticators_user FOREIGN KEY (workspace_id, user_id)
    REFERENCES users(workspace_id, id) ON DELETE CASCADE
);

-- 8. Traditional baseline sessions
CREATE TABLE traditional_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_activity_at timestamptz NOT NULL DEFAULT now(),
  idle_expires_at timestamptz NOT NULL,
  absolute_expires_at timestamptz NOT NULL,
  revoked_at timestamptz NULL,
  revocation_reason text NULL,
  CONSTRAINT uq_trad_sessions_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT fk_trad_sessions_user FOREIGN KEY (workspace_id, user_id)
    REFERENCES users(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT chk_trad_idle_le_abs CHECK (idle_expires_at <= absolute_expires_at)
);

CREATE INDEX idx_trad_sessions_ws_user ON traditional_sessions (workspace_id, user_id, created_at DESC);

-- 9. Pending HASSP login transactions
CREATE TABLE login_transactions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  state text NOT NULL CHECK (state IN ('PASSWORD_VERIFIED', 'KEYS_PENDING', 'CONSUMED', 'CANCELLED')),
  device_public_key jsonb NULL,
  session_public_key jsonb NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz NULL,
  failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  CONSTRAINT uq_login_tx_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT fk_login_tx_user FOREIGN KEY (workspace_id, user_id)
    REFERENCES users(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_login_tx_expires ON login_transactions (expires_at);

-- 10. HASSP session families
CREATE TABLE session_families (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  device_id uuid NOT NULL,
  state text NOT NULL CHECK (state IN ('ACTIVE', 'DORMANT', 'RECOVERING', 'LOCKED', 'TERMINATED')),
  prior_state text NULL CHECK (prior_state IS NULL OR prior_state IN ('DORMANT', 'LOCKED')),
  current_generation integer NOT NULL CHECK (current_generation >= 1),
  risk_score smallint NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
  risk_reasons jsonb NOT NULL DEFAULT '[]'::jsonb,
  recovery_count integer NOT NULL DEFAULT 0 CHECK (recovery_count >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_activity_at timestamptz NOT NULL DEFAULT now(),
  idle_deadline timestamptz NOT NULL,
  recovery_deadline timestamptz NULL,
  absolute_expires_at timestamptz NOT NULL,
  last_verified_at timestamptz NOT NULL DEFAULT now(),
  terminated_at timestamptz NULL,
  termination_reason text NULL,
  last_verified_ip_signal bytea NULL,
  last_verified_ua_hash bytea NULL,
  CONSTRAINT uq_session_families_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT fk_session_families_user FOREIGN KEY (workspace_id, user_id)
    REFERENCES users(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_session_families_device FOREIGN KEY (workspace_id, device_id)
    REFERENCES devices(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT chk_families_idle_le_abs CHECK (idle_deadline <= absolute_expires_at),
  CONSTRAINT chk_families_rec_le_abs CHECK (recovery_deadline IS NULL OR recovery_deadline <= absolute_expires_at),
  CONSTRAINT chk_families_recovering_prior CHECK (
    (state = 'RECOVERING' AND prior_state IS NOT NULL) OR
    (state <> 'RECOVERING' AND prior_state IS NULL)
  ),
  CONSTRAINT chk_families_terminated_ts CHECK (
    (state = 'TERMINATED' AND terminated_at IS NOT NULL) OR
    (state <> 'TERMINATED' AND terminated_at IS NULL)
  )
);

CREATE INDEX idx_session_families_lookup ON session_families (workspace_id, user_id, device_id, state);
CREATE INDEX idx_session_families_deadlines ON session_families (state, idle_deadline, recovery_deadline, absolute_expires_at);

-- 11. HASSP session generations
CREATE TABLE session_generations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  family_id uuid NOT NULL,
  session_id uuid NOT NULL UNIQUE,
  generation_number integer NOT NULL CHECK (generation_number >= 1),
  session_public_key jsonb NOT NULL,
  key_fingerprint bytea NOT NULL CHECK (octet_length(key_fingerprint) = 32),
  status text NOT NULL CHECK (status IN ('CURRENT', 'REVOKED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz NULL,
  reason text NULL,
  CONSTRAINT uq_session_generations_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT uq_generations_family_num UNIQUE (family_id, generation_number),
  CONSTRAINT uq_generations_family_fp UNIQUE (family_id, key_fingerprint),
  CONSTRAINT fk_generations_family FOREIGN KEY (workspace_id, family_id)
    REFERENCES session_families(workspace_id, id) ON DELETE CASCADE
);

CREATE UNIQUE INDEX uq_one_current_generation_per_family
  ON session_generations (family_id)
  WHERE status = 'CURRENT';

-- 12. HASSP session credentials (AT / RT)
CREATE TABLE session_credentials (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  generation_id uuid NOT NULL,
  credential_type text NOT NULL CHECK (credential_type IN ('ACCESS', 'RECOVERY')),
  token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
  status text NOT NULL CHECK (status IN ('ACTIVE', 'EXPIRED', 'ROTATED', 'REVOKED')),
  issued_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz NULL,
  replaced_by uuid NULL,
  CONSTRAINT uq_session_credentials_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT fk_credentials_generation FOREIGN KEY (workspace_id, generation_id)
    REFERENCES session_generations(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_credentials_replaced_by FOREIGN KEY (workspace_id, replaced_by)
    REFERENCES session_credentials(workspace_id, id) ON DELETE SET NULL,
  CONSTRAINT chk_credentials_exp_gt_issued CHECK (expires_at > issued_at)
);

CREATE UNIQUE INDEX uq_one_active_credential_per_gen_type
  ON session_credentials (generation_id, credential_type)
  WHERE status = 'ACTIVE';

-- 13. HASSP safe session context
CREATE TABLE session_contexts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  family_id uuid NOT NULL UNIQUE,
  last_route text NOT NULL DEFAULT '/bank',
  ui_context jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT fk_contexts_family FOREIGN KEY (workspace_id, family_id)
    REFERENCES session_families(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT chk_context_size CHECK (octet_length(ui_context::text) <= 4096)
);

-- 14. Security challenges (one-time)
CREATE TABLE security_challenges (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  generation_id uuid NULL,
  login_id uuid NULL,
  purpose text NOT NULL CHECK (purpose IN ('LOGIN', 'RENEWAL', 'RECOVERY', 'UNLOCK', 'STEP_UP')),
  challenge_hash bytea NOT NULL UNIQUE CHECK (octet_length(challenge_hash) = 32),
  webauthn_challenge_hash bytea NULL CHECK (webauthn_challenge_hash IS NULL OR octet_length(webauthn_challenge_hash) = 32),
  binding_context jsonb NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  consumed_at timestamptz NULL,
  invalidated_at timestamptz NULL,
  failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
  CONSTRAINT fk_challenges_generation FOREIGN KEY (workspace_id, generation_id)
    REFERENCES session_generations(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_challenges_login FOREIGN KEY (workspace_id, login_id)
    REFERENCES login_transactions(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT chk_challenges_owner CHECK (
    (purpose = 'LOGIN' AND login_id IS NOT NULL AND generation_id IS NULL) OR
    (purpose <> 'LOGIN' AND generation_id IS NOT NULL AND login_id IS NULL)
  )
);

CREATE UNIQUE INDEX uq_open_login_challenge
  ON security_challenges (login_id, purpose)
  WHERE login_id IS NOT NULL AND consumed_at IS NULL AND invalidated_at IS NULL;

CREATE UNIQUE INDEX uq_open_gen_challenge
  ON security_challenges (generation_id, purpose)
  WHERE generation_id IS NOT NULL AND consumed_at IS NULL AND invalidated_at IS NULL;

-- 15. Replay proof ledger
CREATE TABLE request_proofs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  generation_id uuid NOT NULL,
  request_id uuid NOT NULL,
  proof_hash bytea NOT NULL CHECK (octet_length(proof_hash) = 32),
  issued_at timestamptz NOT NULL,
  accepted_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  purpose text NOT NULL,
  CONSTRAINT uq_request_proofs_gen_rid UNIQUE (generation_id, request_id),
  CONSTRAINT fk_request_proofs_generation FOREIGN KEY (workspace_id, generation_id)
    REFERENCES session_generations(workspace_id, id) ON DELETE CASCADE
);

CREATE INDEX idx_request_proofs_expires ON request_proofs (expires_at);

-- 16. Transfer intents (one-use step-up authorization)
CREATE TABLE transfer_intents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  user_id uuid NOT NULL,
  account_id uuid NOT NULL,
  mode text NOT NULL CHECK (mode IN ('TRADITIONAL', 'HASSP')),
  family_id uuid NULL,
  generation_id uuid NULL,
  traditional_session_id uuid NULL,
  destination_code text NOT NULL,
  amount numeric(15, 2) NOT NULL CHECK (amount > 0 AND amount <= 10000.00),
  currency char(3) NOT NULL DEFAULT 'INR' CHECK (currency = 'INR'),
  idempotency_key uuid NOT NULL,
  operation_hash bytea NOT NULL CHECK (octet_length(operation_hash) = 32),
  state text NOT NULL CHECK (state IN ('PREPARED', 'AUTHORIZED', 'CONSUMED', 'INVALIDATED')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  authorized_at timestamptz NULL,
  grant_expires_at timestamptz NULL,
  consumed_at timestamptz NULL,
  CONSTRAINT uq_transfer_intents_ws_id UNIQUE (workspace_id, id),
  CONSTRAINT uq_transfer_intents_idemp UNIQUE (workspace_id, user_id, idempotency_key),
  CONSTRAINT fk_transfer_intents_user FOREIGN KEY (workspace_id, user_id)
    REFERENCES users(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_transfer_intents_account FOREIGN KEY (workspace_id, account_id)
    REFERENCES accounts(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_transfer_intents_family FOREIGN KEY (workspace_id, family_id)
    REFERENCES session_families(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_transfer_intents_gen FOREIGN KEY (workspace_id, generation_id)
    REFERENCES session_generations(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_transfer_intents_trad FOREIGN KEY (workspace_id, traditional_session_id)
    REFERENCES traditional_sessions(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT chk_transfer_intent_owner CHECK (
    (mode = 'HASSP' AND family_id IS NOT NULL AND generation_id IS NOT NULL AND traditional_session_id IS NULL) OR
    (mode = 'TRADITIONAL' AND traditional_session_id IS NOT NULL AND family_id IS NULL AND generation_id IS NULL)
  )
);

CREATE INDEX idx_transfer_intents_ws_state ON transfer_intents (workspace_id, state, expires_at);

-- 17. Dummy transactions
CREATE TABLE transactions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  account_id uuid NOT NULL,
  amount numeric(15, 2) NOT NULL CHECK (amount > 0),
  direction text NOT NULL CHECK (direction IN ('DEBIT', 'CREDIT')),
  description text NOT NULL,
  status text NOT NULL CHECK (status IN ('COMPLETED', 'REVERSED')),
  idempotency_key uuid NOT NULL,
  transfer_intent_id uuid NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_transactions_idemp UNIQUE (workspace_id, account_id, idempotency_key),
  CONSTRAINT fk_transactions_account FOREIGN KEY (workspace_id, account_id)
    REFERENCES accounts(workspace_id, id) ON DELETE CASCADE,
  CONSTRAINT fk_transactions_intent FOREIGN KEY (workspace_id, transfer_intent_id)
    REFERENCES transfer_intents(workspace_id, id) ON DELETE SET NULL
);

CREATE INDEX idx_transactions_history ON transactions (workspace_id, account_id, created_at DESC);

-- 18. Security & telemetry events (ordered sequence)
CREATE TABLE security_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  workspace_id uuid NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
  family_id uuid NULL,
  traditional_session_id uuid NULL,
  event_type text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('INFO', 'WARN', 'HIGH', 'CRITICAL')),
  client_label text NOT NULL CHECK (client_label IN ('A', 'B', 'C', 'LAB', 'UNKNOWN')),
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
  CONSTRAINT fk_security_events_family FOREIGN KEY (workspace_id, family_id)
    REFERENCES session_families(workspace_id, id) ON DELETE SET NULL,
  CONSTRAINT fk_security_events_trad FOREIGN KEY (workspace_id, traditional_session_id)
    REFERENCES traditional_sessions(workspace_id, id) ON DELETE SET NULL
);

CREATE INDEX idx_security_events_ws_seq ON security_events (workspace_id, sequence);

-- Immutability triggers for absolute_expires_at
CREATE OR REPLACE FUNCTION prevent_absolute_expiry_mutation()
RETURNS TRIGGER AS $$
BEGIN
  IF NEW.absolute_expires_at IS DISTINCT FROM OLD.absolute_expires_at THEN
    RAISE EXCEPTION 'absolute_expires_at is immutable after creation';
  END IF;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_session_families_immutable_abs_expiry
  BEFORE UPDATE ON session_families
  FOR EACH ROW
  EXECUTE FUNCTION prevent_absolute_expiry_mutation();

CREATE TRIGGER trg_traditional_sessions_immutable_abs_expiry
  BEFORE UPDATE ON traditional_sessions
  FOR EACH ROW
  EXECUTE FUNCTION prevent_absolute_expiry_mutation();
