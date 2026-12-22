-- Initial schema. No user or invitation is seeded.
CREATE TABLE users (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 email text NOT NULL CHECK (email=lower(trim(email)) AND length(email) BETWEEN 3 AND 254),
 role text NOT NULL CHECK (role IN ('admin','client')),
 status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','suspended')),
 email_verified_at timestamptz,
 approved_at timestamptz,
 approved_by uuid REFERENCES users(id),
 storage_prefix uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
 quota_bytes bigint NOT NULL DEFAULT 2000000000 CHECK (quota_bytes>=0 AND quota_bytes<=2000000000),
 created_at timestamptz NOT NULL DEFAULT now(),
 CONSTRAINT active_client_approved CHECK (role='admin' OR status!='active' OR (email_verified_at IS NOT NULL AND approved_at IS NOT NULL AND approved_by IS NOT NULL)),
 UNIQUE(email)
);
CREATE UNIQUE INDEX users_single_admin ON users(role) WHERE role='admin';
CREATE TABLE invitation_tokens (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 email text NOT NULL CHECK (email=lower(trim(email)) AND length(email) BETWEEN 3 AND 254),
 token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
 issued_by uuid NOT NULL REFERENCES users(id),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 revoked_at timestamptz,
 CHECK (expires_at>created_at AND expires_at<=created_at+interval '10 minutes')
);
CREATE INDEX invitation_email_idx ON invitation_tokens(email,expires_at);
CREATE TABLE email_verification (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 consumed_at timestamptz,
 CHECK (expires_at>created_at)
);
CREATE TABLE user_sessions (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 token_hash bytea NOT NULL UNIQUE CHECK (octet_length(token_hash)=32),
 created_at timestamptz NOT NULL DEFAULT now(),
 expires_at timestamptz NOT NULL,
 revoked_at timestamptz,
 CHECK (expires_at>created_at)
);
CREATE INDEX sessions_user_idx ON user_sessions(user_id,expires_at);
CREATE TABLE legal_cases (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 client_id uuid NOT NULL REFERENCES users(id),
 title_ciphertext bytea,
 state text NOT NULL DEFAULT 'open' CHECK (state IN ('open','closed','archived')),
 created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(id,client_id)
);
CREATE INDEX cases_client_idx ON legal_cases(client_id);
CREATE TABLE case_files (
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 case_id uuid NOT NULL,
 client_id uuid NOT NULL,
 storage_backend text NOT NULL DEFAULT 'railway-s3',
 bucket_name text NOT NULL,
 object_key text NOT NULL UNIQUE,
 name_ciphertext bytea,
 size_bytes bigint NOT NULL CHECK (size_bytes>0 AND size_bytes<=2000000000),
 state text NOT NULL DEFAULT 'reserved' CHECK (state IN ('reserved','stored','failed','deleted')),
 upload_reservation_expires_at timestamptz,
 encryption_version smallint NOT NULL DEFAULT 1 CHECK(encryption_version>0),
 created_at timestamptz NOT NULL DEFAULT now(),
 FOREIGN KEY(case_id,client_id) REFERENCES legal_cases(id,client_id)
);
CREATE INDEX case_files_client_idx ON case_files(client_id,state);
CREATE TABLE audit_events (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 actor_id uuid REFERENCES users(id),
 target_user_id uuid REFERENCES users(id),
 event_type text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 80),
 outcome text NOT NULL CHECK (outcome IN ('success','denied','pending','error')),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_target_idx ON audit_events(target_user_id,created_at DESC);
CREATE INDEX audit_actor_idx ON audit_events(actor_id,created_at DESC);

