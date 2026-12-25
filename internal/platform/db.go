package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Querier hem havuz hem transaction tarafından sağlanır.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func OpenDB(ctx context.Context, url string, maxConns int) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("DATABASE_URL geçersiz: %w", err)
	}
	cfg.ConnConfig.RuntimeParams["timezone"] = "UTC"
	cfg.MaxConns = int32(maxConns)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("veritabanına bağlanılamadı: %w", err)
	}
	return pool, nil
}

// Ortak tablolar: her servisin kendi veritabanında bulunur.
const commonSchema = `
CREATE TABLE IF NOT EXISTS outbox (
  seq bigserial PRIMARY KEY, id uuid NOT NULL, topic text NOT NULL, key text NOT NULL,
  payload jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS processed_events (
  id uuid NOT NULL, topic text NOT NULL, processed_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (id, topic));
CREATE INDEX IF NOT EXISTS processed_events_at ON processed_events (processed_at);
CREATE TABLE IF NOT EXISTS idempotency_keys (
  actor text NOT NULL, key text NOT NULL, route text NOT NULL, request_hash text NOT NULL,
  status int, body jsonb, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (actor, key, route));
CREATE TABLE IF NOT EXISTS device_refs (
  device_id uuid PRIMARY KEY, hostname text NOT NULL, site_id uuid, group_ids uuid[] NOT NULL DEFAULT '{}',
  os_type text NOT NULL DEFAULT '', os_version text NOT NULL DEFAULT '', status text NOT NULL DEFAULT 'active',
  serial_number text NOT NULL DEFAULT '', updated_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS device_refs_site ON device_refs (site_id);
`

func lockID(s string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return int64(h.Sum64() >> 1)
}

type migration struct{ name, up, down string }

func loadMigrations(fsys fs.FS) ([]migration, error) {
	if fsys == nil {
		return nil, nil
	}
	files, err := fs.Glob(fsys, "migrations/*.sql")
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var out []migration
	for _, f := range files {
		b, err := fs.ReadFile(fsys, f)
		if err != nil {
			return nil, err
		}
		up, down, ok := strings.Cut(string(b), "-- +down")
		if !ok {
			return nil, fmt.Errorf("%s: '-- +down' bölümü yok; geri alınamaz migration kabul edilmez", f)
		}
		out = append(out, migration{strings.TrimSuffix(strings.TrimPrefix(f, "migrations/"), ".sql"), up, down})
	}
	return out, nil
}

// Migrate bekleyen migration'ları sırayla, her birini kendi transaction'ında uygular.
// Danışma kilidi sayesinde birden çok replica aynı anda başlatılabilir.
func Migrate(ctx context.Context, db *pgxpool.Pool, fsys fs.FS) error {
	ms, err := loadMigrations(fsys)
	if err != nil {
		return err
	}
	conn, err := db.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", lockID("migrate")); err != nil {
		return err
	}
	defer conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", lockID("migrate"))
	if _, err := conn.Exec(ctx, "CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());"+commonSchema); err != nil {
		return fmt.Errorf("ortak şema: %w", err)
	}
	for _, m := range ms {
		var done bool
		if err := conn.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE name=$1)", m.name).Scan(&done); err != nil {
			return err
		}
		if done {
			continue
		}
		if err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, m.up); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO schema_migrations(name) VALUES($1)", m.name)
			return err
		}); err != nil {
			return fmt.Errorf("migration %s: %w", m.name, err)
		}
	}
	return nil
}

// MigrateDown son uygulanan migration'ı geri alır.
func MigrateDown(ctx context.Context, db *pgxpool.Pool, fsys fs.FS) (string, error) {
	ms, err := loadMigrations(fsys)
	if err != nil {
		return "", err
	}
	var last string
	if err := db.QueryRow(ctx, "SELECT name FROM schema_migrations ORDER BY name DESC LIMIT 1").Scan(&last); err != nil {
		return "", err
	}
	for _, m := range ms {
		if m.name != last {
			continue
		}
		return last, pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, m.down); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "DELETE FROM schema_migrations WHERE name=$1", last)
			return err
		})
	}
	return "", fmt.Errorf("migration dosyası yok: %s", last)
}

// One, sorgunun ilk satırını JSON nesnesi olarak döndürür. INSERT/UPDATE ... RETURNING destekler.
func One(ctx context.Context, q Querier, sql string, args ...any) (json.RawMessage, error) {
	var b []byte
	err := q.QueryRow(ctx, "WITH q AS ("+sql+") SELECT to_jsonb(q) FROM q", args...).Scan(&b)
	return b, err
}

// Many, sorgu satırlarını JSON nesneleri dizisi olarak döndürür.
func Many(ctx context.Context, q Querier, sql string, args ...any) ([]json.RawMessage, error) {
	rows, err := q.Query(ctx, "WITH q AS ("+sql+") SELECT to_jsonb(q) FROM q", args...)
	if err != nil {
		return nil, err
	}
	out := []json.RawMessage{}
	defer rows.Close()
	for rows.Next() {
		var b []byte
		if err := rows.Scan(&b); err != nil {
			return nil, err
		}
		out = append(out, append(json.RawMessage(nil), b...))
	}
	return out, rows.Err()
}

// Into, One sonucunu verilen yapıya çözer.
func Into(ctx context.Context, q Querier, dst any, sql string, args ...any) error {
	b, err := One(ctx, q, sql, args...)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, dst)
}

// IntoAll, Many sonucunu tipli dilime çözer.
func IntoAll[T any](ctx context.Context, q Querier, sql string, args ...any) ([]T, error) {
	rows, err := Many(ctx, q, sql, args...)
	if err != nil {
		return nil, err
	}
	out := make([]T, len(rows))
	for i, r := range rows {
		if err := json.Unmarshal(r, &out[i]); err != nil {
			return nil, err
		}
	}
	return out, nil
}
