CREATE TABLE assets (id uuid PRIMARY KEY, tenant_id uuid NOT NULL DEFAULT '00000000-0000-0000-0000-000000000001', asset_tag text NOT NULL UNIQUE, name text NOT NULL, type text NOT NULL CHECK (type IN ('computer','server','network','peripheral','service','other')), status text NOT NULL DEFAULT 'in_stock' CHECK (status IN ('in_stock','in_use','in_repair','retired','disposed')),
  serial_number text NOT NULL DEFAULT '', device_id uuid UNIQUE, user_email text, site_id uuid, purchase_date date, purchase_cost numeric, supplier text NOT NULL DEFAULT '', warranty_end date, created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz);
CREATE INDEX assets_serial ON assets (serial_number) WHERE serial_number <> '';
CREATE SEQUENCE asset_tag_seq START 10001;
CREATE TABLE asset_relationships (id uuid PRIMARY KEY, from_asset_id uuid NOT NULL REFERENCES assets, to_asset_id uuid NOT NULL REFERENCES assets, relation_type text NOT NULL CHECK (relation_type IN ('runs_on','depends_on','connected_to')), created_at timestamptz NOT NULL DEFAULT now(), UNIQUE (from_asset_id, to_asset_id, relation_type), CHECK (from_asset_id <> to_asset_id));
CREATE TABLE licenses (id uuid PRIMARY KEY, product text NOT NULL, match_pattern text NOT NULL, total_seats int NOT NULL CHECK (total_seats >= 0), expiry_date date, created_at timestamptz NOT NULL DEFAULT now(), deleted_at timestamptz);
CREATE TABLE installed_software (device_id uuid NOT NULL, name text NOT NULL, version text NOT NULL DEFAULT '', PRIMARY KEY (device_id, name));
CREATE INDEX installed_software_name ON installed_software (lower(name) text_pattern_ops);
-- +down
DROP TABLE installed_software, licenses, asset_relationships, assets;
DROP SEQUENCE asset_tag_seq;
