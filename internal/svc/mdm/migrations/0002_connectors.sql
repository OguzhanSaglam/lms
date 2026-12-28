ALTER TABLE mobile_devices ADD COLUMN connector text NOT NULL DEFAULT 'client' CHECK (connector IN ('client','apple','android')),
  ADD COLUMN ownership text NOT NULL DEFAULT 'company' CHECK (ownership IN ('company','personal')),
  ADD COLUMN udid text UNIQUE, ADD COLUMN push_magic text, ADD COLUMN unlock_token bytea, ADD COLUMN cert_expires_at timestamptz,
  ADD COLUMN external_name text UNIQUE, ADD COLUMN policy_version bigint, ADD COLUMN pushed_at timestamptz, ADD COLUMN push_error text NOT NULL DEFAULT '',
  ADD COLUMN details jsonb NOT NULL DEFAULT '{}';
ALTER TABLE mobile_commands DROP CONSTRAINT mobile_commands_type_check;
ALTER TABLE mobile_commands ADD CONSTRAINT mobile_commands_type_check CHECK (type IN ('lock','wipe','retire','locate','install_profile','remove_profile','install_app','remove_app','clear_passcode','restart','lost_on','lost_off','refresh','security_info','renew')),
  ADD COLUMN not_now boolean NOT NULL DEFAULT false, ADD COLUMN operation text;
ALTER TABLE mobile_apps ADD COLUMN bundle_id text NOT NULL DEFAULT '';
CREATE TABLE mobile_assignments (device_id uuid NOT NULL REFERENCES mobile_devices, kind text NOT NULL CHECK (kind IN ('profile','app')), ref_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (device_id, kind, ref_id));
CREATE TABLE mobile_connectors (name text PRIMARY KEY, secret bytea NOT NULL, public jsonb NOT NULL DEFAULT '{}', updated_at timestamptz NOT NULL DEFAULT now());
-- +down
DROP TABLE mobile_connectors, mobile_assignments;
ALTER TABLE mobile_apps DROP COLUMN bundle_id;
DELETE FROM mobile_commands WHERE type NOT IN ('lock','wipe','locate','install_profile','install_app');
ALTER TABLE mobile_commands DROP COLUMN not_now, DROP COLUMN operation, DROP CONSTRAINT mobile_commands_type_check;
ALTER TABLE mobile_commands ADD CONSTRAINT mobile_commands_type_check CHECK (type IN ('lock','wipe','locate','install_profile','install_app'));
ALTER TABLE mobile_devices DROP COLUMN connector, DROP COLUMN ownership, DROP COLUMN udid, DROP COLUMN push_magic, DROP COLUMN unlock_token, DROP COLUMN cert_expires_at, DROP COLUMN external_name, DROP COLUMN policy_version, DROP COLUMN pushed_at, DROP COLUMN push_error, DROP COLUMN details;
