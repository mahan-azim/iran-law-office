ALTER TABLE users ADD COLUMN google_sub text UNIQUE;
ALTER TABLE users ADD COLUMN accepted_at timestamptz;
ALTER TABLE users DROP CONSTRAINT users_status_check;
ALTER TABLE users ADD CONSTRAINT users_status_check CHECK (status IN ('pending','approved','active','suspended','rejected'));
ALTER TABLE users ALTER COLUMN quota_bytes SET DEFAULT 0;
UPDATE users SET quota_bytes=0 WHERE role='client' AND status<>'active';
ALTER TABLE users ADD CONSTRAINT users_quota_only_active CHECK (role='admin' OR (status='active' AND quota_bytes=2000000000 AND accepted_at IS NOT NULL) OR (status<>'active' AND quota_bytes=0));
CREATE TABLE registration_limits (
 email text PRIMARY KEY,
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts BETWEEN 0 AND 41),
 blocked_until timestamptz,
 permanently_blocked boolean NOT NULL DEFAULT false,
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE account_acceptance (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash bytea NOT NULL UNIQUE CHECK(octet_length(token_hash)=32),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 revoked_at timestamptz,
 CHECK(expires_at>created_at)
);
CREATE INDEX acceptance_user_idx ON account_acceptance(user_id,expires_at);
CREATE TABLE auth_rate_windows (id text PRIMARY KEY, window_start timestamptz NOT NULL, hits integer NOT NULL DEFAULT 0);

