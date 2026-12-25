CREATE TABLE dex_samples (id uuid PRIMARY KEY, device_id uuid NOT NULL, captured_at timestamptz NOT NULL, boot_ms numeric, app_launch_ms numeric, crash_count int NOT NULL DEFAULT 0, hang_count int NOT NULL DEFAULT 0, cpu_percent numeric, memory_percent numeric, UNIQUE (device_id, captured_at));
CREATE TABLE dex_scores_daily (id uuid PRIMARY KEY, device_id uuid NOT NULL, day date NOT NULL, score numeric NOT NULL, boot_ms numeric, app_launch_ms numeric, crash_count int NOT NULL, hang_count int NOT NULL, cpu_percent numeric, memory_percent numeric, UNIQUE (device_id, day));
CREATE TABLE surveys (id uuid PRIMARY KEY, question text NOT NULL, public_token text NOT NULL UNIQUE, is_active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE survey_responses (id uuid PRIMARY KEY, survey_id uuid NOT NULL REFERENCES surveys, score int NOT NULL CHECK (score BETWEEN 1 AND 5), comment text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now());
-- +down
DROP TABLE survey_responses, surveys, dex_scores_daily, dex_samples;
