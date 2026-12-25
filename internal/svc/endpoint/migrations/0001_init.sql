CREATE TABLE distribution_nodes (id uuid PRIMARY KEY, site_id uuid NOT NULL, hostname text NOT NULL, lan_url text NOT NULL, status text NOT NULL DEFAULT 'active', cache_bytes bigint NOT NULL DEFAULT 0, capacity_bytes bigint NOT NULL DEFAULT 0,
  fetched_bytes bigint NOT NULL DEFAULT 0, served_bytes bigint NOT NULL DEFAULT 0, window_start text NOT NULL DEFAULT '', window_end text NOT NULL DEFAULT '', bandwidth_kbps int NOT NULL DEFAULT 0, last_report_at timestamptz, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE sites (id uuid PRIMARY KEY, tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', name text NOT NULL UNIQUE, type text NOT NULL CHECK (type IN ('hq','branch','remote')), distribution_node_id uuid REFERENCES distribution_nodes, created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE distribution_nodes ADD FOREIGN KEY (site_id) REFERENCES sites;
CREATE TABLE devices (id uuid PRIMARY KEY, tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', hostname text NOT NULL, serial_number text NOT NULL DEFAULT '', device_type text NOT NULL DEFAULT 'computer', os_type text NOT NULL, os_version text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','offline','retired')), compliance_state text NOT NULL DEFAULT 'compliant' CHECK (compliance_state IN ('compliant','non_compliant','pending')), site_id uuid NOT NULL REFERENCES sites, group_ids uuid[] NOT NULL DEFAULT '{}',
  last_seen_at timestamptz, last_ip text, agent_version text NOT NULL DEFAULT '', certificate_serial text, certificate_expires_at timestamptz, primary_user text, retired_at timestamptz, decommissioned_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz);
CREATE INDEX devices_site ON devices (site_id);
CREATE INDEX devices_seen ON devices (last_seen_at) WHERE status = 'active';
CREATE UNIQUE INDEX devices_serial ON devices (site_id, serial_number) WHERE serial_number <> '' AND status <> 'retired';
CREATE TABLE device_users (device_id uuid NOT NULL REFERENCES devices, username text NOT NULL, last_logon_at timestamptz, is_primary boolean NOT NULL DEFAULT false, PRIMARY KEY (device_id, username));
CREATE TABLE inventory_snapshots (id uuid PRIMARY KEY, device_id uuid NOT NULL REFERENCES devices, captured_at timestamptz NOT NULL, content_hash text NOT NULL, hardware_json jsonb NOT NULL DEFAULT '{}', os_json jsonb NOT NULL DEFAULT '{}', network_json jsonb NOT NULL DEFAULT '{}', software_hash text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (device_id, captured_at));
CREATE TABLE device_software (id uuid PRIMARY KEY, device_id uuid NOT NULL REFERENCES devices, name text NOT NULL, version text NOT NULL DEFAULT '', publisher text NOT NULL DEFAULT '', install_date date, source text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now(), UNIQUE (device_id, name));
CREATE TABLE policies (id uuid PRIMARY KEY, tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', name text NOT NULL UNIQUE, type text NOT NULL CHECK (type IN ('config','security','patch','dlp')), version int NOT NULL DEFAULT 1, definition jsonb NOT NULL, is_active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE policy_versions (policy_id uuid NOT NULL REFERENCES policies, version int NOT NULL, definition jsonb NOT NULL, created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (policy_id, version));
CREATE TABLE policy_assignments (policy_id uuid NOT NULL REFERENCES policies, target_type text NOT NULL CHECK (target_type IN ('all','site','group','device')), target_id uuid, os_type text NOT NULL DEFAULT '');
CREATE UNIQUE INDEX policy_assignments_uq ON policy_assignments (policy_id, target_type, coalesce(target_id,'00000000-0000-0000-0000-000000000000'), os_type);
CREATE TABLE device_policy_state (device_id uuid NOT NULL REFERENCES devices, policy_id uuid NOT NULL REFERENCES policies, applied_version int NOT NULL DEFAULT 0, state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','compliant','non_compliant')), last_applied_at timestamptz, error text NOT NULL DEFAULT '', PRIMARY KEY (device_id, policy_id));
CREATE INDEX device_policy_state_policy ON device_policy_state (policy_id, state);
CREATE TABLE groups (id uuid PRIMARY KEY, name text NOT NULL UNIQUE, rule_json jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE group_members (group_id uuid NOT NULL REFERENCES groups ON DELETE CASCADE, device_id uuid NOT NULL REFERENCES devices, PRIMARY KEY (group_id, device_id));
CREATE INDEX group_members_device ON group_members (device_id);
CREATE TABLE agent_tasks (id uuid PRIMARY KEY, device_id uuid NOT NULL REFERENCES devices, type text NOT NULL, payload jsonb NOT NULL DEFAULT '{}', content_hash text, source text NOT NULL, source_ref text NOT NULL DEFAULT '',
  state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','delivered','downloading','running','verifying','done','failed','expired','cancelled')), not_before timestamptz, deadline timestamptz, exit_code int, log text, error text, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX agent_tasks_open ON agent_tasks (device_id) WHERE state NOT IN ('done','failed','expired','cancelled');
CREATE INDEX agent_tasks_ref ON agent_tasks (source, source_ref);
CREATE INDEX agent_tasks_content ON agent_tasks (content_hash) WHERE content_hash IS NOT NULL;
CREATE VIEW device_effective_policies AS
  SELECT DISTINCT d.id AS device_id, p.id AS policy_id FROM policies p JOIN policy_assignments a ON a.policy_id = p.id JOIN devices d ON d.status <> 'retired' AND (a.os_type = '' OR a.os_type = d.os_type)
    AND (a.target_type = 'all' OR (a.target_type = 'site' AND a.target_id = d.site_id) OR (a.target_type = 'device' AND a.target_id = d.id) OR (a.target_type = 'group' AND a.target_id = ANY (d.group_ids))) WHERE p.is_active;
-- +down
DROP VIEW device_effective_policies;
DROP TABLE agent_tasks, group_members, groups, device_policy_state, policy_assignments, policy_versions, policies, device_software, inventory_snapshots, device_users, devices;
ALTER TABLE sites DROP COLUMN distribution_node_id;
DROP TABLE distribution_nodes, sites;
