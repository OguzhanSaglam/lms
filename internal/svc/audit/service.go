// Package audit: yönetici işlemlerinin değişmez, hash zincirli denetim kaydı.
package audit

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"time"

	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "audit", Migrations: migrations, Init: initService}

func initService(ctx context.Context, a *p.App) error {
	parts := func(ctx context.Context) error {
		now := time.Now().UTC()
		m := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		for i := -1; i <= 2; i++ {
			s := m.AddDate(0, i, 0)
			if _, err := a.DB.Exec(ctx, fmt.Sprintf("CREATE TABLE IF NOT EXISTS audit_events_%s PARTITION OF audit_events FOR VALUES FROM ('%s') TO ('%s')", s.Format("2006_01"), s.Format("2006-01-02"), s.AddDate(0, 1, 0).Format("2006-01-02"))); err != nil {
				return err
			}
		}
		// 1 yıldan eski ay, çevrimiçi tablodan ayrılır; veri arşive taşınana kadar kendi tablosunda durur.
		old := "audit_events_" + m.AddDate(0, -13, 0).Format("2006_01")
		var on bool
		if err := a.DB.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_inherits WHERE inhparent='audit_events'::regclass AND inhrelid=to_regclass($1))", old).Scan(&on); err != nil || !on {
			return err
		}
		_, err := a.DB.Exec(ctx, "ALTER TABLE audit_events DETACH PARTITION "+old)
		return err
	}
	if err := parts(ctx); err != nil {
		return err
	}
	a.Every("partitions", 12*time.Hour, parts)

	a.On(p.TopicAudit, func(ctx context.Context, q p.Querier, e *p.Event) error {
		var d struct {
			ActorID    string          `json:"actor_id"`
			ActorEmail string          `json:"actor_email"`
			Action     string          `json:"action"`
			Outcome    string          `json:"outcome"`
			TargetType string          `json:"target_type"`
			TargetID   string          `json:"target_id"`
			Details    json.RawMessage `json:"details"`
			IP         string          `json:"ip"`
			Service    string          `json:"service"`
			Reason     string          `json:"reason"`
		}
		if err := e.Decode(&d); err != nil {
			return err
		}
		var details *string
		if len(d.Details) > 0 {
			s := string(d.Details)
			details = &s
		}
		var prev string // satır kilidi zinciri tek sıraya sokar
		if err := q.QueryRow(ctx, "SELECT last_hash FROM audit_chain FOR UPDATE").Scan(&prev); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `WITH i AS (INSERT INTO audit_events(id,occurred_at,actor_id,actor_email,action,outcome,service,target_type,target_id,details,reason,ip,correlation_id,prev_hash,hash)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,$12,$13,$14,audit_hash($14,$1,$2,$3,$5,$6,$9,$10::jsonb)) RETURNING hash, seq) UPDATE audit_chain SET last_hash=i.hash, last_seq=i.seq FROM i`,
			e.ID, e.OccurredAt.Truncate(time.Microsecond), d.ActorID, d.ActorEmail, d.Action, d.Outcome, d.Service, d.TargetType, d.TargetID, details, d.Reason, d.IP, e.CorrelationID, prev); err != nil {
			return err
		}
		// Çift kopya: kayıt SIEM hattına da iletilir.
		return p.Emit(ctx, q, p.TopicLogRaw, d.ActorID, map[string]any{"source": "lms-audit", "type": "json", "received_at": e.OccurredAt,
			"fields": map[string]any{"message": d.ActorEmail + " " + d.Action, "event.action": d.Action, "event.outcome": d.Outcome, "event.category": "iam", "user.name": d.ActorEmail, "source.ip": d.IP, "log.source": "lms-audit"}})
	})

	a.Read("GET /api/v1/audit-events", "audit.read", func(c *p.Ctx) (any, error) {
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		return c.Query("SELECT id,occurred_at,actor_id,actor_email,action,outcome,service,target_type,target_id,details,reason,ip,correlation_id FROM audit_events WHERE true").
			Eq("actor", "actor_email").Eq("action", "action").Eq("outcome", "outcome").Eq("service", "service").Eq("target_id", "target_id").Search("search", "actor_email", "action", "target_id").Page()
	})
	a.Read("GET /api/v1/audit-events/verify", "audit.read", func(c *p.Ctx) (any, error) {
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		return c.One(`WITH r AS (SELECT seq, hash, prev_hash, lag(hash) OVER (ORDER BY seq) AS before, audit_hash(prev_hash,id,occurred_at,actor_id,action,outcome,target_id,details) AS calc FROM audit_events)
			SELECT count(*) AS checked, coalesce(bool_and(hash=calc AND (before IS NULL OR prev_hash=before)),true) AND coalesce((SELECT last_hash=(SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1) FROM audit_chain WHERE last_seq>0),true) AS intact,
			min(seq) FILTER (WHERE hash<>calc OR (before IS NOT NULL AND prev_hash<>before)) AS first_broken_seq FROM r`)
	})
	return nil
}
