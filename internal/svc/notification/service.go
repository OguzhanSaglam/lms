// Package notification: olayları e-posta, Slack, Teams ve web kancalarına iletir.
package notification

import (
	"bytes"
	"context"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "notification", Migrations: migrations, Init: initService}

var rank = map[string]int{"low": 0, "info": 0, "medium": 1, "high": 2, "critical": 3}

type svc struct {
	*p.App
	seal *p.Sealer
}

func str(d map[string]any, k string) string { v, _ := d[k].(string); return v }

// describe, olayı insan diline çevirir. Boş başlık, bildirim gerekmediği anlamına gelir.
func describe(tr func(string) string, topic string, d map[string]any) (sev, title, body string) {
	sev = str(d, "severity")
	switch topic {
	case p.TopicSiemAlert:
		return sev, tr("Güvenlik olayı: ") + str(d, "title"), fmt.Sprintf(tr("Risk puanı %v"), d["risk_score"])
	case p.TopicThreat:
		return sev, tr("Tehdit: ") + str(d, "title"), tr("Cihaz: ") + str(d, "hostname")
	case p.TopicMonitoringAlert:
		return sev, tr("İzleme alarmı: ") + str(d, "node_name"), str(d, "message")
	case p.TopicMonitoringCleared:
		return sev, tr("Alarm kapandı: ") + str(d, "node_name"), tr("Cihaz yeniden yanıt veriyor.")
	case p.TopicDLPEvent:
		return sev, tr("Veri koruma: ") + str(d, "rule_name"), tr("Cihaz: ") + str(d, "hostname")
	case p.TopicSLABreached:
		return "high", str(d, "ticket_no") + tr(" süresini aştı"), str(d, "title")
	case p.TopicTicketCreated:
		if str(d, "priority") == "critical" {
			return "critical", tr("Kritik talep: ") + str(d, "ticket_no"), str(d, "title")
		}
	case p.TopicPatchDeployment:
		if str(d, "status") == "paused" {
			return "high", tr("Yama dağıtımı durdu: ") + str(d, "name"), str(d, "pause_reason")
		}
	case p.TopicComplianceChanged:
		if str(d, "state") == "non_compliant" {
			return "medium", str(d, "hostname") + " politikaya uymuyor", str(d, "policy_name") + ": " + str(d, "error")
		}
	case p.TopicDLQAlert:
		return "high", str(d, "title"), str(d, "error")
	}
	return "", "", ""
}

func initService(_ context.Context, a *p.App) error {
	s := &svc{App: a}
	var err error
	if s.seal, err = a.Sealer("notification"); err != nil {
		return err
	}
	for _, t := range []string{p.TopicSiemAlert, p.TopicThreat, p.TopicMonitoringAlert, p.TopicMonitoringCleared, p.TopicDLPEvent, p.TopicSLABreached, p.TopicTicketCreated, p.TopicPatchDeployment, p.TopicComplianceChanged, p.TopicDLQAlert} {
		a.On(t, func(ctx context.Context, q p.Querier, e *p.Event) error {
			var d map[string]any
			if err := e.Decode(&d); err != nil {
				return err
			}
			sev, title, body := describe(a.Cfg.Tr, e.Type, d)
			if title == "" {
				return nil
			}
			if _, ok := rank[sev]; !ok {
				sev = "medium"
			}
			chs, err := p.IntoAll[struct {
				ID  string `json:"id"`
				Min string `json:"min_severity"`
			}](ctx, q, "SELECT id,min_severity FROM channels WHERE is_active AND deleted_at IS NULL")
			if err != nil {
				return err
			}
			for _, ch := range chs {
				if rank[sev] < rank[ch.Min] {
					continue
				}
				if _, err := q.Exec(ctx, "INSERT INTO deliveries(id,channel_id,title,body,severity) VALUES($1,$2,$3,$4,$5)", p.NewID(), ch.ID, title, body, sev); err != nil {
					return err
				}
			}
			return nil
		})
	}
	a.Read("GET /api/v1/notification-channels", "notification.manage", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT id,name,type,min_severity,is_active,created_at FROM channels WHERE deleted_at IS NULL").Page()
	})
	a.Write("POST /api/v1/notification-channels", "notification.manage", "notification.channel.create", func(c *p.Ctx) (any, error) {
		in := struct {
			Name        string `json:"name"`
			Type        string `json:"type"`
			Target      string `json:"target"`
			MinSeverity string `json:"min_severity"`
		}{MinSeverity: "high"}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		if in.Type == "email" {
			if _, err := mail.ParseAddress(in.Target); err != nil {
				return nil, p.Invalid("target", "geçerli bir e-posta girin")
			}
		} else if u, err := url.Parse(in.Target); err != nil || u.Host == "" || (u.Scheme != "https" && !s.Cfg.Bool("ALLOW_HTTP_WEBHOOK", false)) {
			return nil, p.Invalid("target", "https:// adresi olmalı")
		}
		id := p.NewID()
		c.Target("notification_channel", id, map[string]string{"name": in.Name, "type": in.Type}) // adres gizli olabilir, denetime yazılmaz
		c.Status(201)
		return c.One("INSERT INTO channels(id,name,type,target_encrypted,min_severity) VALUES($1,$2,$3,$4,$5) RETURNING id,name,type,min_severity,is_active,created_at", id, in.Name, in.Type, s.seal.Seal([]byte(in.Target), id), in.MinSeverity)
	})
	a.Write("DELETE /api/v1/notification-channels/{id}", "notification.manage", "notification.channel.delete", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("notification_channel", id, nil)
		return c.One("UPDATE channels SET deleted_at=now(), is_active=false WHERE id=$1 AND deleted_at IS NULL RETURNING id", id)
	})
	a.Write("POST /api/v1/notification-channels/{id}/test", "notification.manage", "notification.channel.test", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("notification_channel", id, nil)
		c.Status(202)
		return c.One("INSERT INTO deliveries(id,channel_id,title,body,severity) SELECT $1,id,$3::text,$4::text,'low' FROM channels WHERE id=$2 AND deleted_at IS NULL RETURNING id,state", p.NewID(), id, a.Cfg.Tr("Deneme bildirimi"), a.Cfg.Tr("LMS bildirim kanalı çalışıyor."))
	})
	a.Read("GET /api/v1/notifications", "notification.manage", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT d.id,c.name AS channel_name,d.title,d.severity,d.state,d.attempts,d.last_error,d.created_at FROM deliveries d LEFT JOIN channels c ON c.id=d.channel_id WHERE true").Eq("state", "d.state").Page()
	})
	a.Internal("POST /internal/v1/emails", func(c *p.Ctx) (any, error) {
		var in struct {
			To         []string `json:"to"`
			Title      string   `json:"title"`
			Body       string   `json:"body"`
			Name       string   `json:"attachment_name"`
			Attachment []byte   `json:"attachment"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		for _, x := range in.To {
			if _, err := mail.ParseAddress(x); err != nil {
				return nil, p.Invalid("to", x)
			}
		}
		_, err := c.Exec("INSERT INTO deliveries(id,recipients,title,body,severity,attachment_name,attachment) VALUES($1,$2,$3,$4,'low',nullif($5,''),$6)", p.NewID(), in.To, in.Title, in.Body, in.Name, in.Attachment)
		return map[string]bool{"ok": true}, err
	})
	a.Go(s.sender)
	a.Every("retention", 6*time.Hour, func(ctx context.Context) error {
		_, err := a.DB.Exec(ctx, "DELETE FROM deliveries WHERE state<>'pending' AND created_at<now()-interval '30 days'")
		return err
	})
	return nil
}

func (s *svc) sender(ctx context.Context) {
	t := time.NewTicker(s.Cfg.Dur("DELIVERY_POLL", 2*time.Second))
	defer t.Stop()
	for {
		for {
			ok, err := s.sendOne(ctx)
			if err != nil && ctx.Err() == nil {
				s.Log.ErrorContext(ctx, "bildirim kuyruğu işlenemedi", "err", err)
			}
			if !ok || err != nil {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sendOne, sıradaki teslimatı kiralar ve gönderir. Başarısızlık üstel beklemeyle 6 kez denenir.
func (s *svc) sendOne(ctx context.Context) (bool, error) {
	var d struct {
		id, title, body, sev string
		ch, typ, attName     *string
		target, att          []byte
		rcpt                 []string
		attempts             int
	}
	err := s.DB.QueryRow(ctx, `UPDATE deliveries d SET attempts=attempts+1, next_at=now()+make_interval(secs=>30*power(3,attempts)) FROM (SELECT d.id, c.id AS cid, c.type, c.target_encrypted FROM deliveries d LEFT JOIN channels c ON c.id=d.channel_id WHERE d.state='pending' AND d.next_at<=now() ORDER BY d.next_at LIMIT 1 FOR UPDATE OF d SKIP LOCKED) x
		WHERE d.id=x.id RETURNING d.id,d.title,d.body,d.severity,x.cid,x.type,x.target_encrypted,d.recipients,d.attachment_name,d.attachment,d.attempts`).
		Scan(&d.id, &d.title, &d.body, &d.sev, &d.ch, &d.typ, &d.target, &d.rcpt, &d.attName, &d.att, &d.attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	typ, target := "email", ""
	if d.ch != nil {
		b, err := s.seal.Open(d.target, *d.ch)
		if err != nil {
			return true, err
		}
		typ, target = *d.typ, string(b)
		if typ == "email" {
			d.rcpt = []string{target}
		}
	}
	if typ == "email" {
		name := ""
		if d.attName != nil {
			name = *d.attName
		}
		err = s.sendMail(d.rcpt, d.title, d.body, name, d.att)
	} else {
		err = s.sendHook(ctx, typ, target, d.sev, d.title, d.body)
	}
	state, msg := "sent", ""
	if err != nil {
		state, msg = "pending", err.Error()
		if d.attempts >= 6 {
			state = "failed"
		}
		s.Log.WarnContext(ctx, "bildirim gönderilemedi", "delivery", d.id, "attempt", d.attempts, "err", err)
		s.Metrics.Add("notification_failures_total", 1, "type", typ)
	}
	_, err = s.DB.Exec(ctx, "UPDATE deliveries SET state=$2, last_error=$3 WHERE id=$1", d.id, state, msg)
	return true, err
}

func (s *svc) sendHook(ctx context.Context, typ, target, sev, title, body string) error {
	var v any
	switch typ {
	case "slack":
		v = map[string]string{"text": "*" + title + "*\n" + body}
	case "teams": // Workflows web kancası Adaptive Card bekler
		v = map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": map[string]any{"type": "AdaptiveCard", "version": "1.4", "body": []any{
			map[string]any{"type": "TextBlock", "text": title, "weight": "Bolder", "wrap": true}, map[string]any{"type": "TextBlock", "text": body, "wrap": true}}}}}}
	default:
		v = map[string]string{"severity": sev, "title": title, "body": body}
	}
	b, _ := json.Marshal(v)
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(b))
	if err != nil {
		return errors.New("adres geçersiz")
	}
	req.Header.Set("Content-Type", "application/json")
	r, err := s.HTTP.Do(req)
	if err != nil {
		var ue *url.Error // hata metni gizli adresi içermesin
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<16))
	r.Body.Close()
	if r.StatusCode >= 300 {
		return fmt.Errorf("karşı taraf %d döndürdü", r.StatusCode)
	}
	return nil
}

func (s *svc) sendMail(to []string, subject, body, attName string, att []byte) error {
	host := s.Cfg["SMTP_HOST"]
	if host == "" {
		return errors.New("SMTP_HOST tanımlı değil")
	}
	from, port := s.Cfg.Str("SMTP_FROM", "lms@kurum.local"), s.Cfg.Str("SMTP_PORT", "587")
	clean := strings.NewReplacer("\r", " ", "\n", " ")
	var m bytes.Buffer
	fmt.Fprintf(&m, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\n", from, clean.Replace(strings.Join(to, ", ")), mime.QEncoding.Encode("utf-8", clean.Replace(subject)), time.Now().Format(time.RFC1123Z), p.NewID(), host)
	b64 := func(b []byte) string {
		x, out := base64.StdEncoding.EncodeToString(b), strings.Builder{}
		for len(x) > 76 {
			out.WriteString(x[:76] + "\r\n")
			x = x[76:]
		}
		return out.String() + x + "\r\n"
	}
	if attName == "" {
		m.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64([]byte(body)))
	} else {
		bd := "lms" + strings.ReplaceAll(p.NewID(), "-", "")
		fmt.Fprintf(&m, "Content-Type: multipart/mixed; boundary=%s\r\n\r\n--%s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n%s--%s\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename*=utf-8''%s\r\n\r\n%s--%s--\r\n",
			bd, bd, b64([]byte(body)), bd, url.PathEscape(attName), b64(att), bd)
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(time.Minute))
	if port == "465" {
		conn = tls.Client(conn, &tls.Config{ServerName: host})
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return err
		}
	} else if port != "465" && !s.Cfg.Bool("SMTP_ALLOW_PLAIN", false) {
		return errors.New("SMTP sunucusu TLS desteklemiyor")
	}
	if u := s.Cfg["SMTP_USER"]; u != "" {
		if err := c.Auth(smtp.PlainAuth("", u, s.Cfg["SMTP_PASSWORD"], host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	for _, x := range to {
		if err := c.Rcpt(x); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(m.Bytes()); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
