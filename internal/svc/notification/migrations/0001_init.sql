CREATE TABLE channels (id uuid PRIMARY KEY, name text NOT NULL, type text NOT NULL CHECK (type IN ('teams','slack','email','webhook')), target_encrypted bytea NOT NULL, min_severity text NOT NULL DEFAULT 'high' CHECK (min_severity IN ('low','medium','high','critical')),
  is_active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz);
CREATE TABLE deliveries (id uuid PRIMARY KEY, channel_id uuid REFERENCES channels, recipients text[] NOT NULL DEFAULT '{}', title text NOT NULL, body text NOT NULL, severity text NOT NULL, attachment_name text, attachment bytea,
  state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','sent','failed')), attempts int NOT NULL DEFAULT 0, next_at timestamptz NOT NULL DEFAULT now(), last_error text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX deliveries_due ON deliveries (next_at) WHERE state = 'pending';
-- +down
DROP TABLE deliveries, channels;
