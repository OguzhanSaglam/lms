CREATE TABLE monitored_nodes (id uuid PRIMARY KEY, name text NOT NULL, ip text NOT NULL, type text NOT NULL DEFAULT 'server' CHECK (type IN ('server','switch','router','firewall','app','other')), check_type text NOT NULL DEFAULT 'icmp' CHECK (check_type IN ('icmp','tcp','http','snmp')), port int NOT NULL DEFAULT 0, path text NOT NULL DEFAULT '/',
  snmp_community_encrypted bytea, parent_id uuid REFERENCES monitored_nodes, site_id uuid, probe text NOT NULL DEFAULT 'center' CHECK (probe IN ('center','site')), poll_interval_sec int NOT NULL DEFAULT 60 CHECK (poll_interval_sec BETWEEN 1 AND 86400), threshold_ms int NOT NULL DEFAULT 500, fail_after int NOT NULL DEFAULT 3,
  state text NOT NULL DEFAULT 'unknown' CHECK (state IN ('unknown','up','down','degraded')), fail_count int NOT NULL DEFAULT 0, slow_count int NOT NULL DEFAULT 0, latency_ms numeric, last_error text NOT NULL DEFAULT '', last_check_at timestamptz, next_check_at timestamptz NOT NULL DEFAULT now(), created_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz);
CREATE INDEX monitored_nodes_due ON monitored_nodes (next_check_at) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX monitored_nodes_uq ON monitored_nodes (ip, check_type, port) WHERE deleted_at IS NULL;
CREATE TABLE alarms (id uuid PRIMARY KEY, node_id uuid NOT NULL REFERENCES monitored_nodes, metric text NOT NULL, severity text NOT NULL, state text NOT NULL DEFAULT 'active' CHECK (state IN ('active','acked','cleared')), message text NOT NULL, root_alarm_id uuid REFERENCES alarms, acked_by text, first_seen_at timestamptz NOT NULL DEFAULT now(), cleared_at timestamptz);
CREATE UNIQUE INDEX alarms_open ON alarms (node_id, metric) WHERE state <> 'cleared';
CREATE TABLE discovery_jobs (id uuid PRIMARY KEY, cidr text NOT NULL, site_id uuid, status text NOT NULL DEFAULT 'pending', found int NOT NULL DEFAULT 0, created_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz);
-- +down
DROP TABLE discovery_jobs, alarms, monitored_nodes;
