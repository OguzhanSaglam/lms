CREATE TABLE dlp_policies (id uuid PRIMARY KEY, name text NOT NULL UNIQUE, kind text NOT NULL CHECK (kind IN ('usb','content')), action text NOT NULL CHECK (action IN ('block','report')), patterns jsonb NOT NULL DEFAULT '[]', paths jsonb NOT NULL DEFAULT '[]', target jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz);
CREATE TABLE dlp_events (id uuid PRIMARY KEY, device_id uuid NOT NULL, policy_id uuid, rule_name text NOT NULL, action_taken text NOT NULL CHECK (action_taken IN ('blocked','reported')), file_path text NOT NULL DEFAULT '', file_hash text NOT NULL DEFAULT '', match_count int NOT NULL DEFAULT 0, details jsonb NOT NULL DEFAULT '{}', occurred_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX dlp_events_device ON dlp_events (device_id);
-- +down
DROP TABLE dlp_events, dlp_policies;
