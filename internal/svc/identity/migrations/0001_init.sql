CREATE TABLE users (
  id uuid PRIMARY KEY, tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001',
  email text NOT NULL, display_name text NOT NULL, source text NOT NULL DEFAULT 'local' CHECK (source IN ('local','ad','oidc')),
  external_id text, password_hash text, status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  mfa_enabled boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz);
CREATE UNIQUE INDEX users_email ON users (lower(email)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX users_external ON users (source, external_id) WHERE external_id IS NOT NULL AND deleted_at IS NULL;
CREATE TABLE roles (id uuid PRIMARY KEY, name text NOT NULL UNIQUE, description text NOT NULL DEFAULT '', is_system boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE permissions (code text PRIMARY KEY, description text NOT NULL);
CREATE TABLE role_permissions (role_id uuid NOT NULL REFERENCES roles ON DELETE CASCADE, permission text NOT NULL REFERENCES permissions, PRIMARY KEY (role_id, permission));
CREATE TABLE user_roles (user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE, role_id uuid NOT NULL REFERENCES roles, scope_type text NOT NULL CHECK (scope_type IN ('global','site','group')), scope_id uuid,
  CHECK ((scope_type = 'global') = (scope_id IS NULL)));
CREATE UNIQUE INDEX user_roles_uq ON user_roles (user_id, role_id, scope_type, coalesce(scope_id, '00000000-0000-0000-0000-000000000000'));
CREATE TABLE sessions (id uuid PRIMARY KEY, user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE, refresh_hash text NOT NULL, previous_hash text, rotated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL, ip text, user_agent text, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX sessions_refresh ON sessions (refresh_hash);
CREATE INDEX sessions_previous ON sessions (previous_hash);
CREATE TABLE mfa_factors (user_id uuid PRIMARY KEY REFERENCES users ON DELETE CASCADE, type text NOT NULL DEFAULT 'totp', secret_encrypted bytea NOT NULL, verified_at timestamptz, last_step bigint NOT NULL DEFAULT 0);
CREATE TABLE auth_challenges (hash text PRIMARY KEY, kind text NOT NULL, user_id uuid REFERENCES users ON DELETE CASCADE, data text NOT NULL DEFAULT '', attempts int NOT NULL DEFAULT 0, expires_at timestamptz NOT NULL);
CREATE TABLE enrollment_tokens (id uuid PRIMARY KEY, code_hash text NOT NULL UNIQUE, code_hint text NOT NULL, site_id uuid NOT NULL, kind text NOT NULL CHECK (kind IN ('device','distribution_node')),
  max_uses int NOT NULL CHECK (max_uses BETWEEN 1 AND 5000), uses int NOT NULL DEFAULT 0, expires_at timestamptz NOT NULL, revoked_at timestamptz, created_by uuid NOT NULL, created_by_email text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), CHECK (uses <= max_uses));
CREATE TABLE device_certificates (serial text PRIMARY KEY, device_id uuid NOT NULL, kind text NOT NULL, enrollment_id uuid REFERENCES enrollment_tokens, not_before timestamptz NOT NULL, not_after timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','superseded','revoked')), revoked_at timestamptz, reason text);
CREATE INDEX device_certificates_device ON device_certificates (device_id);
CREATE SEQUENCE crl_number;
CREATE TABLE sync_sources (id uuid PRIMARY KEY, name text NOT NULL, type text NOT NULL CHECK (type IN ('ldap')), config_encrypted bytea NOT NULL, role_id uuid REFERENCES roles, is_active boolean NOT NULL DEFAULT true,
  last_sync_at timestamptz, status text NOT NULL DEFAULT 'pending', last_error text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now());
-- +down
DROP TABLE sync_sources, device_certificates, enrollment_tokens, auth_challenges, mfa_factors, sessions, user_roles, role_permissions, permissions, roles, users;
DROP SEQUENCE crl_number;
