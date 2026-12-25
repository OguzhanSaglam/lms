package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

// Olay konuları (docs/05-API-SOZLESMESI.md §4).
const (
	TopicAudit             = "audit.event.recorded"
	TopicUserCreated       = "identity.user.created"
	TopicUserUpdated       = "identity.user.updated"
	TopicUserDeleted       = "identity.user.deleted"
	TopicRoleChanged       = "identity.role.changed"
	TopicSessionRevoked    = "identity.session.revoked"
	TopicCertRevoked       = "identity.certificate.revoked"
	TopicEnrolled          = "endpoint.enrolled"
	TopicDeviceUpdated     = "endpoint.device.updated"
	TopicDecommissioned    = "endpoint.device.decommissioned"
	TopicInventoryUpdated  = "endpoint.inventory.updated"
	TopicComplianceChanged = "endpoint.compliance.changed"
	TopicHealth            = "endpoint.health"
	TopicInventoryReceived = "agent.inventory.received"
	TopicScanReceived      = "agent.scan.received"
	TopicTelemetry         = "agent.telemetry.received"
	TopicTaskRequested     = "agent.task.requested"
	TopicTaskCancelled     = "agent.task.cancelled"
	TopicTaskUpdated       = "agent.task.updated"
	TopicNotify            = "agent.notify.requested"
	TopicScanCompleted     = "patch.scan.completed"
	TopicPatchDeployment   = "patch.deployment.updated"
	TopicPatchCatalog      = "patch.catalog.updated"
	TopicSoftwareCompleted = "software.deployment.completed"
	TopicSoftwareUpdated   = "software.deployment.updated"
	TopicTicketCreated     = "itsm.ticket.created"
	TopicTicketUpdated     = "itsm.ticket.updated"
	TopicSLABreached       = "itsm.sla.breached"
	TopicSiemAlert         = "siem.alert.raised"
	TopicVulnFound         = "vuln.found"
	TopicVulnRemediated    = "vuln.remediated"
	TopicThreat            = "edr.threat.detected"
	TopicThreatSummary     = "edr.threat.summary"
	TopicMonitoringAlert   = "monitoring.alert.raised"
	TopicMonitoringCleared = "monitoring.alert.cleared"
	TopicDLPEvent          = "dlp.alert.raised"
	TopicPAMSession        = "pam.session.updated"
	TopicRemoteEnded       = "remote.session.ended"
	TopicDexScore          = "dex.score.calculated"
	TopicMDMUpdated        = "mdm.device.updated"
	TopicDLQAlert          = "platform.alert.deadletter"
	TopicLogRaw            = "log.raw"
	TopicLogNormalized     = "log.normalized"
	TopicLogEnriched       = "log.enriched"
)

var AllTopics = []string{TopicAudit, TopicUserCreated, TopicUserUpdated, TopicUserDeleted, TopicRoleChanged, TopicSessionRevoked, TopicCertRevoked,
	TopicEnrolled, TopicDeviceUpdated, TopicDecommissioned, TopicInventoryUpdated, TopicComplianceChanged, TopicHealth, TopicInventoryReceived,
	TopicScanReceived, TopicTelemetry, TopicTaskRequested, TopicTaskCancelled, TopicTaskUpdated, TopicNotify, TopicScanCompleted,
	TopicPatchDeployment, TopicPatchCatalog, TopicSoftwareCompleted, TopicSoftwareUpdated, TopicTicketCreated, TopicTicketUpdated,
	TopicSLABreached, TopicSiemAlert, TopicVulnFound, TopicVulnRemediated, TopicThreat, TopicThreatSummary, TopicMonitoringAlert, TopicMonitoringCleared,
	TopicDLPEvent, TopicPAMSession, TopicRemoteEnded, TopicDexScore, TopicMDMUpdated, TopicDLQAlert, TopicLogRaw, TopicLogNormalized, TopicLogEnriched}

const maxMessage = 8 << 20

// Event, tüm konularda kullanılan zarftır (schemas/event-envelope.json).
type Event struct {
	ID            string          `json:"id"`
	Type          string          `json:"type"`
	Version       int             `json:"version"`
	Source        string          `json:"source"`
	OccurredAt    time.Time       `json:"occurred_at"`
	CorrelationID string          `json:"correlation_id"`
	Key           string          `json:"key"`
	Data          json.RawMessage `json:"data"`
}

func (e *Event) Decode(v any) error {
	if err := json.Unmarshal(e.Data, v); err != nil {
		return fmt.Errorf("%s olayı çözülemedi: %w", e.Type, err)
	}
	return nil
}

// Notify, agent'lara WebSocket üzerinden iletilecek bildirimdir (gateway yayımlar).
type Notify struct {
	DeviceIDs []string `json:"device_ids"`
	Type      string   `json:"type"` // refresh_now | task_available | remote_request
	Data      any      `json:"data,omitempty"`
	SpreadSec int      `json:"spread_sec,omitempty"` // yükü yaymak için agent'ın rastgele bekleyeceği üst sınır
}

func EmitNotify(ctx context.Context, q Querier, n Notify) error {
	if len(n.DeviceIDs) == 0 {
		return nil
	}
	return Emit(ctx, q, TopicNotify, n.DeviceIDs[0], n)
}

type eventHandler func(ctx context.Context, q Querier, e *Event) error

func (a *App) openKafka(ctx context.Context, brokers []string) error {
	cl, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.ClientID("lms-"+a.Name),
		kgo.RequiredAcks(kgo.AllISRAcks()), kgo.ProducerBatchMaxBytes(maxMessage), kgo.AllowAutoTopicCreation(),
		kgo.ProducerLinger(5*time.Millisecond), kgo.RecordDeliveryTimeout(30*time.Second), kgo.MaxBufferedRecords(50000))
	if err != nil {
		return err
	}
	a.Kafka = cl
	adm := kadm.NewClient(cl)
	parts, rf := int32(a.Cfg.Int("KAFKA_PARTITIONS", 6)), int16(a.Cfg.Int("KAFKA_REPLICATION", 1))
	cfg := map[string]*string{"max.message.bytes": kadm.StringPtr("8388608")}
	if rf >= 3 {
		cfg["min.insync.replicas"] = kadm.StringPtr("2")
	}
	topics := append([]string{"dlq." + a.Name}, AllTopics...)
	var last error
	for i := 0; i < 30; i++ { // broker birkaç saniye geç açılabilir
		resp, err := adm.CreateTopics(ctx, parts, rf, cfg, topics...)
		if err == nil {
			for _, r := range resp {
				if r.Err != nil && !errors.Is(r.Err, kerr.TopicAlreadyExists) {
					return fmt.Errorf("konu oluşturulamadı %s: %w", r.Topic, r.Err)
				}
			}
			return nil
		}
		last = err
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("kafka'ya bağlanılamadı: %w", last)
}

func newEvent(ctx context.Context, source, topic, key string, data any) (*Event, error) {
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	corr := CorrelationID(ctx)
	if corr == "" {
		corr = NewID()
	}
	return &Event{ID: NewID(), Type: topic, Version: 1, Source: source, OccurredAt: time.Now().UTC(), CorrelationID: corr, Key: key, Data: b}, nil
}

// Emit, olayı transactional outbox'a yazar: iş verisi commit olursa olay da mutlaka yayımlanır.
func Emit(ctx context.Context, q Querier, topic, key string, data any) error {
	e, err := newEvent(ctx, "", topic, key, data)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(e)
	_, err = q.Exec(ctx, "INSERT INTO outbox(id,topic,key,payload) VALUES($1,$2,$3,$4::jsonb)", e.ID, topic, key, string(b))
	return err
}

// Publish, veritabanı olmayan servisler içindir; broker onayı gelmeden dönmez.
func (a *App) Publish(ctx context.Context, topic, key string, data any) error {
	e, err := newEvent(ctx, a.Name, topic, key, data)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(e)
	if err := a.Kafka.ProduceSync(ctx, &kgo.Record{Topic: topic, Key: []byte(key), Value: b}).FirstErr(); err != nil {
		a.Log.ErrorContext(ctx, "olay yayımlanamadı", "topic", topic, "err", err)
		return Unavailable("Olay kuyruğuna yazılamadı")
	}
	return nil
}

// Kick, outbox göndericisini beklemeden uyandırır.
func (a *App) Kick() {
	select {
	case a.kick <- struct{}{}:
	default:
	}
}

// relay, outbox'ı sırayla Kafka'ya taşır. Danışma kilidi, replica'lar arasında sıranın korunmasını sağlar.
func (a *App) relay(ctx context.Context) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	for {
		n, err := a.relayOnce(ctx)
		if err != nil && ctx.Err() == nil {
			a.Log.ErrorContext(ctx, "outbox gönderilemedi", "err", err)
			a.Metrics.Add("outbox_errors_total", 1)
		}
		if n == 500 && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			// Kapanırken bekleyenleri son kez gönder.
			fctx, c := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			_, _ = a.relayOnce(fctx)
			c()
			return
		case <-t.C:
		case <-a.kick:
		}
	}
}

func (a *App) relayOnce(ctx context.Context) (n int, err error) {
	err = pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", lockID("outbox")).Scan(&ok); err != nil || !ok {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT seq,topic,key,payload FROM outbox ORDER BY seq LIMIT 500")
		if err != nil {
			return err
		}
		var seqs []int64
		var recs []*kgo.Record
		for rows.Next() {
			var seq int64
			var topic, key string
			var e Event
			if err := rows.Scan(&seq, &topic, &key, &e); err != nil {
				rows.Close()
				return err
			}
			e.Source = a.Name
			b, _ := json.Marshal(e)
			seqs = append(seqs, seq)
			recs = append(recs, &kgo.Record{Topic: topic, Key: []byte(key), Value: b})
		}
		if err := rows.Err(); err != nil || len(recs) == 0 {
			return err
		}
		if err := a.Kafka.ProduceSync(ctx, recs...).FirstErr(); err != nil {
			return err
		}
		n = len(recs)
		a.Metrics.Add("events_published_total", float64(n))
		_, err = tx.Exec(ctx, "DELETE FROM outbox WHERE seq = ANY($1)", seqs)
		return err
	})
	return n, err
}

// On, konuya idempotent tüketici bağlar: aynı olay iki kez gelse de işleyici bir kez commit olur.
func (a *App) On(topic string, h func(ctx context.Context, q Querier, e *Event) error) {
	prev := a.handlers[topic]
	a.handlers[topic] = func(ctx context.Context, q Querier, e *Event) error {
		if prev != nil {
			if err := prev(ctx, q, e); err != nil {
				return err
			}
		}
		return h(ctx, q, e)
	}
}

func (a *App) consume(ctx context.Context) {
	topics := make([]string, 0, len(a.handlers))
	for t := range a.handlers {
		topics = append(topics, t)
	}
	a.Consume(ctx, "lms-"+a.Name, topics, func(ctx context.Context, recs []*kgo.Record) error {
		for _, r := range recs {
			if err := a.handleRecord(ctx, r); err != nil {
				return err
			}
		}
		return nil
	})
}

// Consume, konuları tüketici grubuyla okur. İşleyici her partition için sıralı çağrılır;
// hata dönerse aynı parti yeniden denenir, offset yalnızca başarıdan sonra ilerler.
func (a *App) Consume(ctx context.Context, group string, topics []string, h func(ctx context.Context, recs []*kgo.Record) error, opts ...kgo.Opt) {
	cl, err := kgo.NewClient(append([]kgo.Opt{kgo.SeedBrokers(strings.Split(a.Cfg["KAFKA_BROKERS"], ",")...), kgo.ClientID("lms-" + a.Name),
		kgo.ConsumerGroup(group), kgo.ConsumeTopics(topics...), kgo.DisableAutoCommit(), kgo.BlockRebalanceOnPoll(),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()), kgo.FetchMaxWait(500 * time.Millisecond),
		kgo.SessionTimeout(30 * time.Second), kgo.RebalanceTimeout(60 * time.Second), kgo.FetchMaxBytes(32 << 20)}, opts...)...)
	if err != nil {
		a.Log.ErrorContext(ctx, "tüketici açılamadı", "err", err)
		return
	}
	defer cl.CloseAllowingRebalance()
	for ctx.Err() == nil {
		fs := cl.PollRecords(ctx, 2000)
		if ctx.Err() != nil {
			return
		}
		fs.EachError(func(t string, p int32, err error) {
			a.Log.WarnContext(ctx, "kafka okuma hatası", "topic", t, "partition", p, "err", err)
		})
		type res struct {
			recs []*kgo.Record
			ok   bool
		}
		ch := make(chan res)
		n := 0
		fs.EachPartition(func(p kgo.FetchTopicPartition) {
			if len(p.Records) == 0 {
				return
			}
			n++
			go func(recs []*kgo.Record) {
				for wait := 200 * time.Millisecond; ; wait = min(wait*2, 15*time.Second) {
					err := h(ctx, recs)
					if err == nil {
						ch <- res{recs, true}
						return
					}
					if ctx.Err() != nil {
						ch <- res{recs, false}
						return
					}
					a.Log.ErrorContext(ctx, "olay partisi işlenemedi, yeniden denenecek", "group", group, "err", err)
					a.Metrics.Add("consumer_retries_total", 1, "group", group)
					select {
					case <-ctx.Done():
					case <-time.After(wait):
					}
				}
			}(p.Records)
		})
		var done []*kgo.Record
		for ; n > 0; n-- {
			if r := <-ch; r.ok {
				done = append(done, r.recs...)
			}
		}
		if len(done) > 0 {
			cctx, c := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			if err := cl.CommitRecords(cctx, done...); err != nil {
				a.Log.WarnContext(ctx, "offset kaydedilemedi", "err", err)
			}
			c()
			a.Metrics.Add("events_consumed_total", float64(len(done)), "group", group)
		}
		cl.AllowRebalance()
	}
}

const maxAttempts = 5

func (a *App) handleRecord(ctx context.Context, r *kgo.Record) error {
	var e Event
	if err := json.Unmarshal(r.Value, &e); err != nil || e.ID == "" {
		return a.DeadLetter(ctx, r, fmt.Errorf("zarf çözülemedi: %v", err))
	}
	ctx = WithCorrelation(ctx, e.CorrelationID)
	h := a.handlers[r.Topic]
	var err error
	for i := 0; i < maxAttempts; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(100<<i) * time.Millisecond):
			}
		}
		if err = a.processOnce(ctx, &e, h); err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return a.DeadLetter(ctx, r, err)
}

func (a *App) processOnce(ctx context.Context, e *Event, h eventHandler) error {
	if a.DB == nil {
		return h(ctx, nil, e)
	}
	return a.Tx(ctx, func(tx pgx.Tx) error {
		t, err := tx.Exec(ctx, "INSERT INTO processed_events(id,topic) VALUES($1,$2) ON CONFLICT DO NOTHING", e.ID, e.Type)
		if err != nil || t.RowsAffected() == 0 {
			return err
		}
		return h(ctx, tx, e)
	})
}

// DeadLetter, işlenemeyen kaydı DLQ konusuna alır ve alarm üretir. DLQ'ya da
// yazılamazsa hata döner; kayıt kaynak konuda kalır ve yeniden denenir.
func (a *App) DeadLetter(ctx context.Context, r *kgo.Record, cause error) error {
	a.Log.ErrorContext(ctx, "olay DLQ'ya alınıyor", "topic", r.Topic, "offset", r.Offset, "err", cause)
	a.Metrics.Add("dead_letters_total", 1, "topic", r.Topic)
	rec := &kgo.Record{Topic: "dlq." + a.Name, Key: r.Key, Value: r.Value, Headers: []kgo.RecordHeader{
		{Key: "original_topic", Value: []byte(r.Topic)}, {Key: "error", Value: []byte(cause.Error())}}}
	if err := a.Kafka.ProduceSync(ctx, rec).FirstErr(); err != nil {
		return err
	}
	return a.Publish(ctx, TopicDLQAlert, a.Name, map[string]any{"service": a.Name, "topic": r.Topic, "error": cause.Error(), "severity": "high",
		"title": a.Name + ": işlenemeyen olay DLQ'ya alındı"})
}
