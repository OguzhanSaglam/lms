CREATE TABLE users (id uuid PRIMARY KEY, email text NOT NULL, display_name text NOT NULL, status text NOT NULL, permissions text[] NOT NULL DEFAULT '{}', updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE teams (id uuid PRIMARY KEY, name text NOT NULL UNIQUE, member_ids uuid[] NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE calendars (id uuid PRIMARY KEY, name text NOT NULL UNIQUE, timezone text NOT NULL, hours jsonb NOT NULL, holidays date[] NOT NULL DEFAULT '{}', created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE sla_policies (id uuid PRIMARY KEY, name text NOT NULL UNIQUE, priority text NOT NULL UNIQUE CHECK (priority IN ('critical','high','medium','low')), response_hours numeric NOT NULL CHECK (response_hours > 0), resolution_hours numeric NOT NULL CHECK (resolution_hours > 0), calendar_id uuid REFERENCES calendars, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE catalog_items (id uuid PRIMARY KEY, name text NOT NULL UNIQUE, description text NOT NULL DEFAULT '', form_schema jsonb NOT NULL DEFAULT '{}', approver_ids uuid[] NOT NULL DEFAULT '{}', team_id uuid REFERENCES teams, is_active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now());
CREATE SEQUENCE ticket_seq START 1001;
CREATE TABLE tickets (id uuid PRIMARY KEY, tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', ticket_no text NOT NULL UNIQUE, type text NOT NULL CHECK (type IN ('incident','request','problem','change')), title text NOT NULL, description text NOT NULL DEFAULT '', priority text NOT NULL CHECK (priority IN ('critical','high','medium','low')),
  status text NOT NULL CHECK (status IN ('new','assigned','in_progress','on_hold','awaiting_approval','resolved','closed','rejected','cancelled')), requester_id uuid, requester_name text NOT NULL DEFAULT '', assignee_id uuid REFERENCES users, team_id uuid REFERENCES teams, device_id uuid, site_id uuid, catalog_item_id uuid REFERENCES catalog_items, form jsonb,
  sla_policy_id uuid REFERENCES sla_policies, response_due_at timestamptz, first_response_at timestamptz, due_at timestamptz, held_at timestamptz, resolution text NOT NULL DEFAULT '', source_key text, resolved_at timestamptz, closed_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX tickets_open ON tickets (due_at) WHERE status NOT IN ('resolved','closed','rejected','cancelled');
CREATE INDEX tickets_requester ON tickets (requester_id);
CREATE UNIQUE INDEX tickets_source ON tickets (source_key) WHERE source_key IS NOT NULL AND status NOT IN ('resolved','closed','rejected','cancelled');
CREATE TABLE ticket_history (id uuid PRIMARY KEY, ticket_id uuid NOT NULL REFERENCES tickets, changed_by text NOT NULL, field text NOT NULL, old_value text, new_value text, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX ticket_history_ticket ON ticket_history (ticket_id);
CREATE TABLE ticket_comments (id uuid PRIMARY KEY, ticket_id uuid NOT NULL REFERENCES tickets, author_id uuid, author_name text NOT NULL, body text NOT NULL, is_internal boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX ticket_comments_ticket ON ticket_comments (ticket_id);
CREATE TABLE sla_breaches (ticket_id uuid NOT NULL REFERENCES tickets, sla_type text NOT NULL CHECK (sla_type IN ('response','resolution')), breached_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (ticket_id, sla_type));
CREATE TABLE approvals (id uuid PRIMARY KEY, ticket_id uuid NOT NULL REFERENCES tickets, seq int NOT NULL, approver_id uuid NOT NULL REFERENCES users, state text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending','approved','rejected','cancelled')), note text NOT NULL DEFAULT '', decided_at timestamptz, created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (ticket_id, seq));
CREATE TABLE automation_rules (id uuid PRIMARY KEY, name text NOT NULL UNIQUE, trigger text NOT NULL, conditions jsonb NOT NULL DEFAULT '[]', action jsonb NOT NULL, is_active boolean NOT NULL DEFAULT true, created_at timestamptz NOT NULL DEFAULT now());
-- +down
DROP TABLE automation_rules, approvals, sla_breaches, ticket_comments, ticket_history, tickets, catalog_items, sla_policies, calendars, teams, users;
DROP SEQUENCE ticket_seq;
