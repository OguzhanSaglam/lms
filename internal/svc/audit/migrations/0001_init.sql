CREATE TABLE audit_events (seq bigserial, id uuid NOT NULL, occurred_at timestamptz NOT NULL, actor_id text NOT NULL, actor_email text NOT NULL DEFAULT '', action text NOT NULL, outcome text NOT NULL, service text NOT NULL,
  target_type text NOT NULL DEFAULT '', target_id text NOT NULL DEFAULT '', details jsonb, reason text NOT NULL DEFAULT '', ip text NOT NULL DEFAULT '', correlation_id text NOT NULL DEFAULT '', prev_hash text NOT NULL, hash text NOT NULL, PRIMARY KEY (id, occurred_at)) PARTITION BY RANGE (occurred_at);
CREATE INDEX audit_events_actor ON audit_events (actor_email, id DESC);
CREATE INDEX audit_events_action ON audit_events (action, id DESC);
CREATE INDEX audit_events_seq ON audit_events (seq);
CREATE TABLE audit_chain (one boolean PRIMARY KEY DEFAULT true CHECK (one), last_hash text NOT NULL, last_seq bigint NOT NULL DEFAULT 0);
INSERT INTO audit_chain(last_hash) VALUES (repeat('0', 64));
CREATE FUNCTION audit_immutable() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'denetim kayıtları değiştirilemez'; END $$;
CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON audit_events FOR EACH ROW EXECUTE FUNCTION audit_immutable();
CREATE FUNCTION audit_hash(prev text, id uuid, at timestamptz, actor text, action text, outcome text, target text, details jsonb) RETURNS text LANGUAGE sql IMMUTABLE AS
  $$ SELECT encode(sha256(convert_to(concat_ws('|', prev, id::text, extract(epoch FROM at)::text, actor, action, outcome, target, coalesce(details::text, '')), 'UTF8')), 'hex') $$;
-- +down
DROP TABLE audit_events, audit_chain;
DROP FUNCTION audit_immutable, audit_hash;
