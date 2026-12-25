CREATE TABLE remote_sessions (id uuid PRIMARY KEY, device_id uuid NOT NULL, admin_id uuid NOT NULL, admin_email text NOT NULL, admin_name text NOT NULL DEFAULT '', reason text NOT NULL DEFAULT '', state text NOT NULL DEFAULT 'waiting_consent' CHECK (state IN ('waiting_consent','active','denied','ended','expired')), consent_required boolean NOT NULL, max_minutes int NOT NULL, recorded boolean NOT NULL, recording_key text, recording_expires_at timestamptz, frame_count int NOT NULL DEFAULT 0,
  approved_by text NOT NULL DEFAULT '', started_at timestamptz, ended_at timestamptz, end_reason text NOT NULL DEFAULT '', agent_joined_at timestamptz, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX remote_sessions_open ON remote_sessions (state) WHERE state IN ('waiting_consent','active');
-- +down
DROP TABLE remote_sessions;
