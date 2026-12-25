// Package itsm: talepler, SLA, katalog, onaylar ve otomasyon.
package itsm

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "itsm", Migrations: migrations, Init: initService}

type svc struct{ *p.App }

// Transitions, talep durum makinesidir.
var Transitions = map[string][]string{
	"new": {"in_progress", "on_hold", "cancelled"}, "assigned": {"in_progress", "on_hold", "cancelled"}, "in_progress": {"resolved", "on_hold"},
	"on_hold": {"in_progress", "cancelled"}, "resolved": {"closed", "in_progress"}, "awaiting_approval": {}, "closed": {}, "rejected": {}, "cancelled": {}}

const slaState = `CASE WHEN t.sla_policy_id IS NULL OR t.due_at IS NULL THEN 'none' WHEN t.status IN ('resolved','closed') THEN CASE WHEN t.resolved_at>t.due_at THEN 'breached' ELSE 'met' END WHEN t.status IN ('rejected','cancelled') THEN 'none'
	WHEN t.status='on_hold' THEN CASE WHEN t.held_at>t.due_at THEN 'breached' ELSE 'met' END WHEN t.due_at<now() THEN 'breached' WHEN t.due_at-now()<(t.due_at-t.created_at)*0.2 THEN 'at_risk' ELSE 'met' END`
const ticketSQL = `SELECT t.*, ` + slaState + ` AS sla_state, u.display_name AS assignee_name, tm.name AS team_name, d.hostname FROM tickets t LEFT JOIN users u ON u.id=t.assignee_id LEFT JOIN teams tm ON tm.id=t.team_id LEFT JOIN device_refs d ON d.device_id=t.device_id`

var closedStates = []string{"resolved", "closed", "rejected", "cancelled"}

func initService(ctx context.Context, a *p.App) error {
	s := &svc{a}
	if err := s.seed(ctx); err != nil {
		return err
	}
	a.TrackDevices(nil)
	onUser := func(ctx context.Context, q p.Querier, e *p.Event) error {
		var u struct {
			ID    string   `json:"user_id"`
			Email string   `json:"email"`
			Name  string   `json:"display_name"`
			St    string   `json:"status"`
			Perms []string `json:"permissions"`
		}
		if err := e.Decode(&u); err != nil {
			return err
		}
		_, err := q.Exec(ctx, "INSERT INTO users VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO UPDATE SET email=excluded.email, display_name=excluded.display_name, status=excluded.status, permissions=excluded.permissions, updated_at=excluded.updated_at", u.ID, u.Email, u.Name, u.St, u.Perms, e.OccurredAt)
		return err
	}
	a.On(p.TopicUserCreated, onUser)
	a.On(p.TopicUserUpdated, onUser)
	a.On(p.TopicUserDeleted, onUser)
	for _, t := range []string{p.TopicEnrolled, p.TopicComplianceChanged, p.TopicSiemAlert, p.TopicVulnFound, p.TopicThreat, p.TopicPatchDeployment, p.TopicMonitoringAlert, p.TopicDLPEvent, p.TopicTicketCreated} {
		a.On(t, s.automate)
	}
	s.ticketRoutes()
	s.configRoutes()
	a.Every("sla", a.Cfg.Dur("SLA_INTERVAL", time.Minute), s.checkSLA)
	a.Every("autoclose", time.Hour, func(ctx context.Context) error {
		_, err := a.DB.Exec(ctx, "UPDATE tickets SET status='closed', closed_at=now(), updated_at=now() WHERE status='resolved' AND resolved_at<now()-make_interval(days=>$1)", a.Cfg.Int("AUTO_CLOSE_DAYS", 5))
		return err
	})
	return nil
}

func (s *svc) seed(ctx context.Context) error {
	if fresh, err := s.Empty(ctx, "automation_rules"); err != nil || !fresh { // yalnızca ilk kurulumda: silinen ya da adı değişen kayıt geri gelmesin
		return err
	}
	tr := s.Cfg.Tr
	cal := p.NewID()
	if _, err := s.DB.Exec(ctx, `INSERT INTO calendars(id,name,timezone,hours) VALUES($1,$3,$2,'{"1":["09:00","18:00"],"2":["09:00","18:00"],"3":["09:00","18:00"],"4":["09:00","18:00"],"5":["09:00","18:00"]}') ON CONFLICT DO NOTHING`, cal, s.Cfg.Str("BUSINESS_TZ", "Europe/Istanbul"), tr("Mesai saatleri")); err != nil {
		return err
	}
	for _, x := range []struct {
		name, pri string
		resp, res float64
		cal       bool
	}{{"Kritik", "critical", 0.5, 4, false}, {"Yüksek", "high", 1, 8, true}, {"Orta", "medium", 4, 18, true}, {"Düşük", "low", 9, 45, true}} { // kritik 7/24, diğerleri mesai saatinde işler
		if _, err := s.DB.Exec(ctx, "INSERT INTO sla_policies(id,name,priority,response_hours,resolution_hours,calendar_id) VALUES($1,$2,$3,$4,$5,CASE WHEN $6 THEN (SELECT id FROM calendars LIMIT 1) END) ON CONFLICT DO NOTHING", p.NewID(), tr(x.name), x.pri, x.resp, x.res, x.cal); err != nil {
			return err
		}
	}
	for _, t := range []string{"Yardım masası", "Sistem ve ağ", "Güvenlik"} {
		if _, err := s.DB.Exec(ctx, "INSERT INTO teams(id,name) VALUES($1,$2) ON CONFLICT DO NOTHING", p.NewID(), tr(t)); err != nil {
			return err
		}
	}
	for _, c := range []string{"Dizüstü bilgisayar", "Yazılım lisansı", "Uzaktan erişim izni", "Ortak klasör yetkisi"} {
		if _, err := s.DB.Exec(ctx, "INSERT INTO catalog_items(id,name,team_id) SELECT $1,$2,id FROM teams WHERE name=$3 ON CONFLICT DO NOTHING", p.NewID(), tr(c), tr("Yardım masası")); err != nil {
			return err
		}
	}
	for _, r := range []struct{ name, trig, cond, act string }{
		{"Uyumsuz cihaz için talep", p.TopicComplianceChanged, `[{"field":"state","op":"eq","value":"non_compliant"}]`, `{"type":"create_ticket","title":"{{hostname}}: {{policy_name}} politikasına uymuyor","description":"{{error}}","priority":"medium","team":"Sistem ve ağ","key":"compliance:{{device_id}}:{{policy_id}}"}`},
		{"Güvenlik olayı için talep", p.TopicSiemAlert, `[{"field":"severity","op":"in","value":"high,critical"}]`, `{"type":"create_ticket","title":"{{title}}","description":"Risk puanı {{risk_score}}. Ayrıntılar güvenlik olayları bölümünde.","priority":"{{severity}}","team":"Güvenlik","key":"siem:{{incident_id}}"}`},
		{"Uç nokta tehdidi için talep", p.TopicThreat, `[{"field":"severity","op":"in","value":"high,critical"}]`, `{"type":"create_ticket","title":"{{hostname}}: {{title}}","description":"{{cmdline}}","priority":"{{severity}}","team":"Güvenlik","key":"edr:{{threat_id}}"}`},
		{"Kritik zafiyet için talep", p.TopicVulnFound, `[{"field":"severity","op":"eq","value":"critical"}]`, `{"type":"create_ticket","title":"{{hostname}}: {{cve_id}} kritik zafiyeti","description":"{{title}}","priority":"high","team":"Sistem ve ağ","key":"vuln:{{device_id}}:{{cve_id}}"}`},
		{"Duran yama dağıtımı için talep", p.TopicPatchDeployment, `[{"field":"status","op":"eq","value":"paused"}]`, `{"type":"create_ticket","title":"Yama dağıtımı durdu: {{name}}","description":"{{pause_reason}}","priority":"high","team":"Sistem ve ağ","key":"patch:{{deployment_id}}"}`},
		{"Kritik izleme alarmı için talep", p.TopicMonitoringAlert, `[{"field":"severity","op":"eq","value":"critical"}]`, `{"type":"create_ticket","title":"{{node_name}} yanıt vermiyor","description":"{{message}}","priority":"critical","team":"Sistem ve ağ","key":"mon:{{alarm_id}}"}`},
	} {
		if _, err := s.DB.Exec(ctx, "INSERT INTO automation_rules(id,name,trigger,conditions,action) VALUES($1,$2,$3,$4::jsonb,$5::jsonb) ON CONFLICT DO NOTHING", p.NewID(), tr(r.name), r.trig, r.cond, tr(r.act)); err != nil {
			return err
		}
	}
	return nil
}

func (s *svc) calendar(ctx context.Context, q p.Querier, policy string) (*Calendar, error) {
	var c Calendar
	err := p.Into(ctx, q, &c, "SELECT c.timezone,c.hours,c.holidays FROM sla_policies s JOIN calendars c ON c.id=s.calendar_id WHERE s.id=$1", policy)
	if pr, internal := p.AsProblem(err); err != nil && !internal && pr.Status == 404 {
		return nil, nil
	}
	return &c, err
}

type newTicket struct {
	Type, Title, Description, Priority, Status    string
	RequesterID, TeamID, DeviceID, SiteID, ItemID *string
	RequesterName, Key                            string
	Form                                          json.RawMessage
}

var prefix = map[string]string{"incident": "INC-", "request": "REQ-", "problem": "PRB-", "change": "CHG-"}

func (s *svc) insert(ctx context.Context, q p.Querier, t newTicket) (string, error) {
	id := p.NewID()
	var pol struct {
		ID   string  `json:"id"`
		Resp float64 `json:"response_hours"`
		Res  float64 `json:"resolution_hours"`
	}
	var polID *string
	var respDue, due *time.Time
	if err := p.Into(ctx, q, &pol, "SELECT id,response_hours,resolution_hours FROM sla_policies WHERE priority=$1", t.Priority); err == nil {
		cal, err := s.calendar(ctx, q, pol.ID)
		if err != nil {
			return "", err
		}
		now := time.Now()
		a, b := cal.Add(now, time.Duration(pol.Resp*float64(time.Hour))), cal.Add(now, time.Duration(pol.Res*float64(time.Hour)))
		polID, respDue, due = &pol.ID, &a, &b
	} else if pr, _ := p.AsProblem(err); pr.Status != 404 {
		return "", err
	}
	if t.Status == "" {
		t.Status = "new"
	}
	var form *string
	if len(t.Form) > 0 {
		f := string(t.Form)
		form = &f
	}
	n, err := q.Exec(ctx, `INSERT INTO tickets(id,ticket_no,type,title,description,priority,status,requester_id,requester_name,team_id,device_id,site_id,catalog_item_id,form,sla_policy_id,response_due_at,due_at,source_key)
		VALUES($1,$2||nextval('ticket_seq'),$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15,$16,$17,nullif($18,'')) ON CONFLICT (source_key) WHERE source_key IS NOT NULL AND status NOT IN ('resolved','closed','rejected','cancelled') DO NOTHING`,
		id, prefix[t.Type], t.Type, t.Title, t.Description, t.Priority, t.Status, t.RequesterID, t.RequesterName, t.TeamID, t.DeviceID, t.SiteID, t.ItemID, form, polID, respDue, due, t.Key)
	if err != nil {
		return "", err
	}
	if n.RowsAffected() == 0 { // aynı kaynak için açık talep zaten var
		return "", nil
	}
	return id, s.emit(ctx, q, p.TopicTicketCreated, id)
}

func (s *svc) emit(ctx context.Context, q p.Querier, topic, id string) error {
	b, err := p.One(ctx, q, "SELECT t.id AS ticket_id,t.ticket_no,t.type,t.title,t.description,t.priority,t.status,t.team_id,t.assignee_id,t.requester_id,t.device_id,t.site_id,t.created_at,t.resolved_at,t.due_at FROM tickets t WHERE t.id=$1", id)
	if err != nil {
		return err
	}
	return p.Emit(ctx, q, topic, id, b)
}

func (s *svc) history(ctx context.Context, q p.Querier, id, by, field string, old, new any) error {
	if fmt.Sprint(old) == fmt.Sprint(new) {
		return nil
	}
	txt := func(v any) *string {
		x, _ := v.(string)
		if x == "" {
			return nil
		}
		return &x
	}
	_, err := q.Exec(ctx, "INSERT INTO ticket_history(id,ticket_id,changed_by,field,old_value,new_value) VALUES($1,$2,$3,$4,$5,$6)", p.NewID(), id, by, field, txt(old), txt(new))
	return err
}

type ticket struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	Status     string     `json:"status"`
	Priority   string     `json:"priority"`
	Requester  string     `json:"requester_id"`
	Assignee   string     `json:"assignee_id"`
	Team       string     `json:"team_id"`
	Site       string     `json:"site_id"`
	Policy     string     `json:"sla_policy_id"`
	Due        *time.Time `json:"due_at"`
	RespDue    *time.Time `json:"response_due_at"`
	Held       *time.Time `json:"held_at"`
	Created    time.Time  `json:"created_at"`
	FirstResp  *time.Time `json:"first_response_at"`
	Resolution string     `json:"resolution"`
}

// load, talebi görme yetkisiyle getirir: talep sahibi, sorumlu, onaycı ya da kapsamlı ITSM yetkisi.
func (s *svc) load(c *p.Ctx, perm string) (*ticket, error) {
	id, err := c.ID("id")
	if err != nil {
		return nil, err
	}
	c.Target("ticket", id, nil)
	lock := ""
	if perm != "itsm.read" {
		lock = " FOR UPDATE"
	}
	var t ticket
	var b []byte
	if err := c.DB().QueryRow(c, "SELECT to_jsonb(t) FROM tickets t WHERE id=$1"+lock, id).Scan(&b); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, err
	}
	if c.P.Allows(perm, t.Site, nil) {
		return &t, nil
	}
	if perm == "itsm.read" {
		if t.Requester == c.P.ID || t.Assignee == c.P.ID {
			return &t, nil
		}
		var ok bool
		if err := c.DB().QueryRow(c, "SELECT EXISTS(SELECT 1 FROM approvals WHERE ticket_id=$1 AND approver_id=$2)", id, c.P.ID).Scan(&ok); err != nil || ok {
			return &t, err
		}
	}
	return nil, p.Forbidden("Bu talebe erişiminiz yok")
}

func (s *svc) ticketRoutes() {
	s.Read("GET /api/v1/tickets", "", func(c *p.Ctx) (any, error) {
		q := c.Query("SELECT * FROM ("+ticketSQL+") t WHERE true").Eq("status", "t.status").Eq("priority", "t.priority").Eq("type", "t.type").Eq("assignee_id", "t.assignee_id").Eq("team_id", "t.team_id").Eq("device_id", "t.device_id").Eq("sla_state", "t.sla_state").Search("search", "t.ticket_no", "t.title")
		if c.Q("open") == "true" {
			q.And("t.status NOT IN ('resolved','closed','rejected','cancelled')")
		}
		if c.Q("sla_state") == "breached" {
			q.And("t.status NOT IN ('resolved','closed')")
		}
		if all, sites, _ := c.P.Scopes("itsm.read"); !all {
			me := q.Arg(c.P.ID)
			q.And("(t.requester_id=" + me + " OR t.assignee_id=" + me + " OR t.site_id=ANY(" + q.Arg(sites) + "::uuid[]))")
		}
		return q.Page()
	})
	s.Read("GET /api/v1/tickets/{id}", "", func(c *p.Ctx) (any, error) {
		t, err := s.load(c, "itsm.read")
		if err != nil {
			return nil, err
		}
		staff := c.P.Allows("itsm.read", t.Site, nil)
		return c.One(`SELECT x.*, $3::jsonb AS transitions,
			coalesce((SELECT jsonb_agg(jsonb_build_object('id',id,'body',body,'author_name',author_name,'is_internal',is_internal,'created_at',created_at) ORDER BY id) FROM ticket_comments WHERE ticket_id=x.id AND ($2 OR NOT is_internal)),'[]') AS comments,
			coalesce((SELECT jsonb_agg(jsonb_build_object('field',h.field,'old_value',coalesce(uo.display_name,tmo.name,h.old_value),'new_value',coalesce(un.display_name,tmn.name,h.new_value),'changed_by',h.changed_by,'created_at',h.created_at) ORDER BY h.id) FROM ticket_history h
				LEFT JOIN users uo ON h.field='assignee_id' AND uo.id::text=h.old_value LEFT JOIN users un ON h.field='assignee_id' AND un.id::text=h.new_value LEFT JOIN teams tmo ON h.field='team_id' AND tmo.id::text=h.old_value LEFT JOIN teams tmn ON h.field='team_id' AND tmn.id::text=h.new_value WHERE h.ticket_id=x.id),'[]') AS history,
			coalesce((SELECT jsonb_agg(jsonb_build_object('id',a.id,'approver_id',a.approver_id,'approver_name',u.display_name,'state',a.state,'decided_at',a.decided_at,'note',a.note,'active',a.state='pending' AND NOT EXISTS (SELECT 1 FROM approvals b WHERE b.ticket_id=a.ticket_id AND b.seq<a.seq AND b.state='pending')) ORDER BY a.seq) FROM approvals a JOIN users u ON u.id=a.approver_id WHERE a.ticket_id=x.id),'[]') AS approvals
			FROM (`+ticketSQL+`) x WHERE x.id=$1`, t.ID, staff, Transitions[t.Status])
	})
	s.Write("POST /api/v1/tickets", "", "itsm.ticket.create", func(c *p.Ctx) (any, error) {
		in := struct {
			Title       string  `json:"title"`
			Description string  `json:"description"`
			Type        string  `json:"type"`
			Priority    string  `json:"priority"`
			DeviceID    *string `json:"device_id"`
		}{Type: "incident", Priority: "medium"}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if in.Title = strings.TrimSpace(in.Title); in.Title == "" || len(in.Title) > 300 {
			return nil, p.Invalid("title", "1 ile 300 karakter arasında olmalı")
		}
		if prefix[in.Type] == "" {
			return nil, p.Invalid("type", "geçersiz")
		}
		if !c.P.Can("itsm.manage") && (in.Priority == "critical" || in.Type == "change" || in.Type == "problem") {
			return nil, p.Forbidden("Bu tür ya da öncelikte talebi yalnızca destek ekibi açabilir")
		}
		site, err := siteOf(c, in.DeviceID)
		if err != nil {
			return nil, err
		}
		id, err := s.insert(c, c.DB(), newTicket{Type: in.Type, Title: in.Title, Description: in.Description, Priority: in.Priority, RequesterID: &c.P.ID, RequesterName: name(c.P), DeviceID: in.DeviceID, SiteID: site})
		if err != nil {
			return nil, err
		}
		c.Target("ticket", id, map[string]string{"title": in.Title, "priority": in.Priority})
		c.Status(201)
		return c.One("SELECT * FROM ("+ticketSQL+") x WHERE id=$1", id)
	})
	s.Write("PATCH /api/v1/tickets/{id}", "itsm.manage", "itsm.ticket.update", s.update)
	s.Write("POST /api/v1/tickets/{id}/comments", "", "itsm.ticket.comment", func(c *p.Ctx) (any, error) {
		t, err := s.load(c, "itsm.read")
		if err != nil {
			return nil, err
		}
		var in struct {
			Body     string `json:"body"`
			Internal bool   `json:"is_internal"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if strings.TrimSpace(in.Body) == "" {
			return nil, p.Invalid("body", "zorunlu")
		}
		staff := c.P.Allows("itsm.manage", t.Site, nil)
		if in.Internal && !staff {
			return nil, p.Forbidden("Ekip içi notu yalnızca destek ekibi yazabilir")
		}
		if staff && !in.Internal && t.FirstResp == nil && t.Requester != c.P.ID {
			if _, err := c.Exec("UPDATE tickets SET first_response_at=now() WHERE id=$1", t.ID); err != nil {
				return nil, err
			}
		}
		c.Status(201)
		b, err := c.One("INSERT INTO ticket_comments(id,ticket_id,author_id,author_name,body,is_internal) VALUES($1,$2,$3,$4,$5,$6) RETURNING *", p.NewID(), t.ID, c.P.ID, name(c.P), in.Body, in.Internal)
		if err != nil {
			return nil, err
		}
		return b, s.emit(c, c.DB(), p.TopicTicketUpdated, t.ID)
	})
	s.Write("POST /api/v1/tickets/{id}/approve", "", "itsm.ticket.approve", s.approve)
	s.Read("GET /api/v1/approvals", "", func(c *p.Ctx) (any, error) {
		return c.Query(`SELECT a.id,a.ticket_id,t.ticket_no,t.title,a.state,a.created_at FROM approvals a JOIN tickets t ON t.id=a.ticket_id WHERE a.approver_id=$1 AND (a.state<>'pending' OR (t.status='awaiting_approval' AND NOT EXISTS (SELECT 1 FROM approvals b WHERE b.ticket_id=a.ticket_id AND b.seq<a.seq AND b.state='pending')))`, c.P.ID).Eq("state", "a.state").Page()
	})
}

func name(u *p.Principal) string {
	if u.Name != "" {
		return u.Name
	}
	return u.Email
}

func siteOf(c *p.Ctx, dev *string) (*string, error) {
	if dev == nil {
		return nil, nil
	}
	if !p.IsUUID(*dev) {
		return nil, p.Invalid("device_id", "geçersiz")
	}
	var site *string
	err := c.DB().QueryRow(c, "SELECT site_id::text FROM device_refs WHERE device_id=$1", *dev).Scan(&site)
	return site, err
}

func (s *svc) update(c *p.Ctx) (any, error) {
	t, err := s.load(c, "itsm.manage")
	if err != nil {
		return nil, err
	}
	var in struct {
		Status     *string `json:"status"`
		Assignee   *string `json:"assignee_id"`
		Team       *string `json:"team_id"`
		Priority   *string `json:"priority"`
		Resolution *string `json:"resolution"`
	}
	if err := c.Body(&in); err != nil {
		return nil, err
	}
	c.Target("ticket", t.ID, in)
	by := name(c.P)
	if in.Priority != nil && *in.Priority != t.Priority {
		if err := s.setPriority(c, t, *in.Priority); err != nil {
			return nil, err
		}
		if err := s.history(c, c.DB(), t.ID, by, "priority", t.Priority, *in.Priority); err != nil {
			return nil, err
		}
	}
	if in.Assignee != nil && *in.Assignee != t.Assignee {
		var ok bool
		if err := c.DB().QueryRow(c, "SELECT EXISTS(SELECT 1 FROM users WHERE id=$1 AND status='active' AND permissions && ARRAY['*','itsm.manage'])", *in.Assignee).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, p.Invalid("assignee_id", "bu kişi talep çözemiyor")
		}
		if _, err := c.Exec("UPDATE tickets SET assignee_id=$2, updated_at=now() WHERE id=$1", t.ID, *in.Assignee); err != nil {
			return nil, err
		}
		if err := s.history(c, c.DB(), t.ID, by, "assignee_id", t.Assignee, *in.Assignee); err != nil {
			return nil, err
		}
		if t.Status == "new" {
			if err := s.move(c, c.DB(), t, "assigned", by, ""); err != nil {
				return nil, err
			}
		}
	}
	if in.Team != nil && *in.Team != t.Team {
		if _, err := c.Exec("UPDATE tickets SET team_id=$2, updated_at=now() WHERE id=$1", t.ID, *in.Team); err != nil {
			return nil, err
		}
		if err := s.history(c, c.DB(), t.ID, by, "team_id", t.Team, *in.Team); err != nil {
			return nil, err
		}
	}
	if in.Status != nil && *in.Status != t.Status {
		if !slices.Contains(Transitions[t.Status], *in.Status) {
			return nil, p.Conflict("Bu durumdan seçilen duruma geçilemez")
		}
		res := ""
		if in.Resolution != nil {
			res = strings.TrimSpace(*in.Resolution)
		}
		if *in.Status == "resolved" && res == "" {
			return nil, p.Invalid("resolution", "nasıl çözüldüğünü yazın")
		}
		if err := s.move(c, c.DB(), t, *in.Status, by, res); err != nil {
			return nil, err
		}
	}
	if err := s.emit(c, c.DB(), p.TopicTicketUpdated, t.ID); err != nil {
		return nil, err
	}
	return c.One("SELECT * FROM ("+ticketSQL+") x WHERE id=$1", t.ID)
}

// setPriority, önceliği değiştirir ve SLA'yı açılış anından itibaren yeniden hesaplar.
func (s *svc) setPriority(c *p.Ctx, t *ticket, pri string) error {
	var pol struct {
		ID   string  `json:"id"`
		Resp float64 `json:"response_hours"`
		Res  float64 `json:"resolution_hours"`
	}
	if err := c.Into(&pol, "SELECT id,response_hours,resolution_hours FROM sla_policies WHERE priority=$1", pri); err != nil {
		return p.Invalid("priority", "geçersiz")
	}
	cal, err := s.calendar(c, c.DB(), pol.ID)
	if err != nil {
		return err
	}
	_, err = c.Exec("UPDATE tickets SET priority=$2, sla_policy_id=$3, response_due_at=$4, due_at=$5, updated_at=now() WHERE id=$1", t.ID, pri, pol.ID, cal.Add(t.Created, time.Duration(pol.Resp*float64(time.Hour))), cal.Add(t.Created, time.Duration(pol.Res*float64(time.Hour))))
	return err
}

// move, durumu değiştirir. Beklemede geçen çalışma süresi çözüm süresine eklenir.
func (s *svc) move(ctx context.Context, q p.Querier, t *ticket, to, by, res string) error {
	due := t.Due
	if t.Status == "on_hold" && t.Held != nil && due != nil {
		cal, err := s.calendar(ctx, q, t.Policy)
		if err != nil {
			return err
		}
		x := cal.Add(*due, cal.Between(*t.Held, time.Now()))
		due = &x
	}
	if _, err := q.Exec(ctx, `UPDATE tickets SET status=$2, due_at=$3, held_at=CASE WHEN $2='on_hold' THEN now() END, resolution=CASE WHEN $4<>'' THEN $4 ELSE resolution END, first_response_at=CASE WHEN $2 IN ('in_progress','resolved') THEN coalesce(first_response_at,now()) ELSE first_response_at END,
		resolved_at=CASE WHEN $2='resolved' THEN now() WHEN $2='closed' THEN resolved_at END, closed_at=CASE WHEN $2='closed' THEN now() END, updated_at=now() WHERE id=$1`, t.ID, to, due, res); err != nil {
		return err
	}
	if res != "" {
		if err := s.history(ctx, q, t.ID, by, "resolution", "", res); err != nil {
			return err
		}
	}
	err := s.history(ctx, q, t.ID, by, "status", t.Status, to)
	t.Status = to
	return err
}

func (s *svc) approve(c *p.Ctx) (any, error) {
	id, err := c.ID("id")
	if err != nil {
		return nil, err
	}
	in := struct {
		Decision string `json:"decision"`
		Note     string `json:"note"`
	}{Decision: "approved"}
	if err := c.Body(&in); err != nil {
		return nil, err
	}
	c.Target("ticket", id, in)
	if in.Decision != "approved" && in.Decision != "rejected" {
		return nil, p.Invalid("decision", "approved ya da rejected olmalı")
	}
	var t ticket
	var b []byte
	if err := c.DB().QueryRow(c, "SELECT to_jsonb(t) FROM tickets t WHERE id=$1 FOR UPDATE", id).Scan(&b); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &t); err != nil {
		return nil, err
	}
	var aid, approver string
	if err := c.DB().QueryRow(c, "SELECT id,approver_id FROM approvals WHERE ticket_id=$1 AND state='pending' ORDER BY seq LIMIT 1", id).Scan(&aid, &approver); err != nil || t.Status != "awaiting_approval" {
		return nil, p.Conflict("Bu talep onay beklemiyor")
	}
	if approver != c.P.ID {
		return nil, p.Forbidden("Onay sırası sizde değil")
	}
	if _, err := c.Exec("UPDATE approvals SET state=$2, note=$3, decided_at=now() WHERE id=$1", aid, in.Decision, in.Note); err != nil {
		return nil, err
	}
	next := ""
	if in.Decision == "rejected" {
		next = "rejected"
		if _, err := c.Exec("UPDATE approvals SET state='cancelled' WHERE ticket_id=$1 AND state='pending'", id); err != nil {
			return nil, err
		}
	} else {
		var left int
		if err := c.DB().QueryRow(c, "SELECT count(*) FROM approvals WHERE ticket_id=$1 AND state='pending'", id).Scan(&left); err != nil {
			return nil, err
		}
		if left == 0 {
			next = "new"
		}
	}
	if next != "" {
		if err := s.move(c, c.DB(), &t, next, name(c.P), ""); err != nil {
			return nil, err
		}
	}
	return map[string]string{"status": t.Status}, s.emit(c, c.DB(), p.TopicTicketUpdated, id)
}

// checkSLA, süresi geçen talepler için ihlal kaydı ve bildirim üretir.
func (s *svc) checkSLA(ctx context.Context) error {
	return s.Tx(ctx, func(tx pgx.Tx) error {
		for typ, cond := range map[string]string{"response": "response_due_at<now() AND first_response_at IS NULL", "resolution": "due_at<now()"} {
			rows, err := p.Many(ctx, tx, `INSERT INTO sla_breaches(ticket_id,sla_type) SELECT id,$1 FROM tickets WHERE `+cond+` AND status IN ('new','assigned','in_progress') ON CONFLICT DO NOTHING
				RETURNING ticket_id, sla_type, (SELECT ticket_no FROM tickets WHERE id=ticket_id) AS ticket_no, (SELECT title FROM tickets WHERE id=ticket_id) AS title`, typ)
			if err != nil {
				return err
			}
			for _, r := range rows {
				var x struct {
					ID string `json:"ticket_id"`
				}
				_ = json.Unmarshal(r, &x)
				if err := p.Emit(ctx, tx, p.TopicSLABreached, x.ID, r); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// ---- Otomasyon ----

type cond struct{ Field, Op, Value string }
type action struct{ Type, Title, Description, Priority, Team, Key string }

var tpl = regexp.MustCompile(`\{\{(\w+)\}\}`)

func fill(t string, d map[string]any) string {
	return tpl.ReplaceAllStringFunc(t, func(m string) string {
		v := d[m[2:len(m)-2]]
		if v == nil {
			return ""
		}
		return fmt.Sprint(v)
	})
}

func matches(cs []cond, d map[string]any) bool {
	for _, c := range cs {
		v := ""
		if x := d[c.Field]; x != nil {
			v = fmt.Sprint(x)
		}
		ok := false
		switch c.Op {
		case "eq":
			ok = v == c.Value
		case "ne":
			ok = v != c.Value
		case "in":
			ok = slices.Contains(strings.Split(c.Value, ","), v)
		case "contains":
			ok = strings.Contains(strings.ToLower(v), strings.ToLower(c.Value))
		}
		if !ok {
			return false
		}
	}
	return true
}

func (s *svc) automate(ctx context.Context, q p.Querier, e *p.Event) error {
	var d map[string]any
	if err := e.Decode(&d); err != nil {
		return err
	}
	rules, err := p.IntoAll[struct {
		Name  string `json:"name"`
		Conds []cond `json:"conditions"`
		Act   action `json:"action"`
	}](ctx, q, "SELECT name,conditions,action FROM automation_rules WHERE trigger=$1 AND is_active ORDER BY id", e.Type)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if !matches(r.Conds, d) {
			continue
		}
		var team *string
		if r.Act.Team != "" {
			_ = q.QueryRow(ctx, "SELECT id::text FROM teams WHERE name=$1", r.Act.Team).Scan(&team)
		}
		switch r.Act.Type {
		case "create_ticket":
			t := newTicket{Type: "incident", Title: strings.TrimSpace(fill(r.Act.Title, d)), Description: fill(r.Act.Description, d), Priority: fill(r.Act.Priority, d), TeamID: team, RequesterName: s.Cfg.Tr("Otomasyon"), Key: fill(r.Act.Key, d)}
			if _, ok := map[string]bool{"critical": true, "high": true, "medium": true, "low": true}[t.Priority]; !ok {
				t.Priority = "medium"
			}
			if len(t.Title) > 300 {
				t.Title = strings.ToValidUTF8(t.Title[:300], "")
			}
			if id, _ := d["device_id"].(string); p.IsUUID(id) {
				t.DeviceID = &id
				if err := q.QueryRow(ctx, "SELECT site_id::text FROM device_refs WHERE device_id=$1", id).Scan(&t.SiteID); err != nil && err != pgx.ErrNoRows {
					return err
				}
			}
			if _, err := s.insert(ctx, q, t); err != nil {
				return err
			}
		case "assign": // yalnızca yeni açılan taleplerde: ekibe yönlendir
			id, _ := d["ticket_id"].(string)
			if team == nil || !p.IsUUID(id) {
				continue
			}
			if n, err := q.Exec(ctx, "UPDATE tickets SET team_id=$2, updated_at=now() WHERE id=$1 AND team_id IS NULL", id, *team); err != nil {
				return err
			} else if n.RowsAffected() > 0 {
				if err := s.history(ctx, q, id, s.Cfg.Tr("Otomasyon")+": "+r.Name, "team_id", "", *team); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// ---- Ayarlar ----

func (s *svc) configRoutes() {
	s.Read("GET /api/v1/teams", "", func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM teams WHERE true").Page() })
	s.Write("POST /api/v1/teams", "itsm.configure", "itsm.team.create", func(c *p.Ctx) (any, error) {
		var in struct {
			Name    string   `json:"name"`
			Members []string `json:"member_ids"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if in.Members == nil {
			in.Members = []string{}
		}
		id := p.NewID()
		c.Target("team", id, in)
		c.Status(201)
		return c.One("INSERT INTO teams(id,name,member_ids) VALUES($1,$2,$3) RETURNING *", id, in.Name, in.Members)
	})
	s.Read("GET /api/v1/technicians", "itsm.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT id,display_name AS name,email FROM users WHERE status='active' AND permissions && ARRAY['*','itsm.manage']").Page()
	})
	s.Read("GET /api/v1/sla/policies", "itsm.read", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT s.*, c.name AS calendar_name FROM sla_policies s LEFT JOIN calendars c ON c.id=s.calendar_id WHERE true").Page()
	})
	s.Write("PUT /api/v1/sla/policies/{id}", "itsm.configure", "itsm.sla.update", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in struct {
			Resp float64 `json:"response_hours"`
			Res  float64 `json:"resolution_hours"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		c.Target("sla_policy", id, in)
		return c.One("UPDATE sla_policies SET response_hours=$2, resolution_hours=$3 WHERE id=$1 RETURNING *", id, in.Resp, in.Res)
	})
	s.Read("GET /api/v1/sla/calendars", "itsm.read", func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM calendars WHERE true").Page() })
	s.Write("PUT /api/v1/sla/calendars/{id}", "itsm.configure", "itsm.calendar.update", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in Calendar
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if _, err := time.LoadLocation(in.Timezone); err != nil || in.Timezone == "" {
			return nil, p.Invalid("timezone", "geçersiz")
		}
		for k, v := range in.Hours {
			if len(k) != 1 || k[0] < '0' || k[0] > '6' || !p.ValidClock(v[0], false) || !p.ValidClock(v[1], false) || v[0] >= v[1] {
				return nil, p.Invalid("hours", "gün 0-6, saat SS:DD olmalı")
			}
		}
		if in.Holidays == nil {
			in.Holidays = []string{}
		}
		c.Target("calendar", id, in)
		return c.One("UPDATE calendars SET timezone=$2, hours=$3, holidays=$4::text[]::date[] WHERE id=$1 RETURNING *", id, in.Timezone, in.Hours, in.Holidays)
	})
	s.Read("GET /api/v1/catalog/items", "", func(c *p.Ctx) (any, error) {
		return c.Query("SELECT i.*, t.name AS team_name, (SELECT coalesce(jsonb_agg(u.display_name),'[]') FROM users u WHERE u.id=ANY(i.approver_ids)) AS approver_names FROM catalog_items i LEFT JOIN teams t ON t.id=i.team_id WHERE i.is_active").Page()
	})
	type itemIn struct {
		Name      string          `json:"name"`
		Desc      string          `json:"description"`
		Form      json.RawMessage `json:"form_schema"`
		Approvers []string        `json:"approver_ids"`
		Team      *string         `json:"team_id"`
	}
	item := func(c *p.Ctx) (in itemIn, err error) {
		if err = c.Body(&in); err != nil {
			return
		}
		if strings.TrimSpace(in.Name) == "" {
			return in, p.Invalid("name", "zorunlu")
		}
		if len(in.Form) == 0 {
			in.Form = json.RawMessage("{}")
		}
		if in.Approvers == nil {
			in.Approvers = []string{}
		}
		return
	}
	s.Write("POST /api/v1/catalog/items", "itsm.configure", "itsm.catalog.create", func(c *p.Ctx) (any, error) {
		in, err := item(c)
		if err != nil {
			return nil, err
		}
		id := p.NewID()
		c.Target("catalog_item", id, in)
		c.Status(201)
		return c.One("INSERT INTO catalog_items(id,name,description,form_schema,approver_ids,team_id) VALUES($1,$2,$3,$4::jsonb,$5,$6) RETURNING *", id, in.Name, in.Desc, string(in.Form), in.Approvers, in.Team)
	})
	s.Write("PUT /api/v1/catalog/items/{id}", "itsm.configure", "itsm.catalog.update", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		in, err := item(c)
		if err != nil {
			return nil, err
		}
		c.Target("catalog_item", id, in)
		return c.One("UPDATE catalog_items SET name=$2, description=$3, form_schema=$4::jsonb, approver_ids=$5, team_id=coalesce($6,team_id) WHERE id=$1 RETURNING *", id, in.Name, in.Desc, string(in.Form), in.Approvers, in.Team)
	})
	s.Write("POST /api/v1/catalog/requests", "", "itsm.catalog.request", func(c *p.Ctx) (any, error) {
		var in struct {
			Item string          `json:"catalog_item_id"`
			Desc string          `json:"description"`
			Form json.RawMessage `json:"form"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if !p.IsUUID(in.Item) {
			return nil, p.Invalid("catalog_item_id", "seçin")
		}
		var it struct {
			Name      string   `json:"name"`
			Approvers []string `json:"approver_ids"`
			Team      *string  `json:"team_id"`
		}
		if err := c.Into(&it, "SELECT name,approver_ids,team_id FROM catalog_items WHERE id=$1 AND is_active", in.Item); err != nil {
			return nil, err
		}
		st := "new"
		if len(it.Approvers) > 0 {
			st = "awaiting_approval"
		}
		id, err := s.insert(c, c.DB(), newTicket{Type: "request", Title: it.Name, Description: in.Desc, Priority: "medium", Status: st, RequesterID: &c.P.ID, RequesterName: name(c.P), TeamID: it.Team, ItemID: &in.Item, Form: in.Form})
		if err != nil {
			return nil, err
		}
		c.Target("ticket", id, map[string]string{"catalog_item": it.Name})
		for i, a := range it.Approvers {
			if _, err := c.Exec("INSERT INTO approvals(id,ticket_id,seq,approver_id) VALUES($1,$2,$3,$4)", p.NewID(), id, i+1, a); err != nil {
				return nil, err
			}
		}
		c.Status(201)
		return c.One("SELECT * FROM ("+ticketSQL+") x WHERE id=$1", id)
	})
	s.Read("GET /api/v1/automation-rules", "itsm.read", func(c *p.Ctx) (any, error) { return c.Query("SELECT * FROM automation_rules WHERE true").Page() })
	s.Write("POST /api/v1/automation-rules", "itsm.configure", "itsm.automation.create", func(c *p.Ctx) (any, error) {
		var in struct {
			Name    string `json:"name"`
			Trigger string `json:"trigger"`
			Conds   []cond `json:"conditions"`
			Action  action `json:"action"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		if in.Action.Type != "create_ticket" && in.Action.Type != "assign" {
			return nil, p.Invalid("action.type", "create_ticket ya da assign olmalı")
		}
		if in.Trigger == p.TopicTicketCreated && in.Action.Type == "create_ticket" {
			return nil, p.Invalid("action.type", "talep açılınca yeniden talep açılamaz") // sonsuz döngü
		}
		if in.Conds == nil {
			in.Conds = []cond{}
		}
		id := p.NewID()
		c.Target("automation_rule", id, in)
		c.Status(201)
		return c.One("INSERT INTO automation_rules(id,name,trigger,conditions,action) VALUES($1,$2,$3,$4,$5) RETURNING *", id, in.Name, in.Trigger, in.Conds, in.Action)
	})
	s.Write("PATCH /api/v1/automation-rules/{id}", "itsm.configure", "itsm.automation.update", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in struct {
			Active bool `json:"is_active"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		c.Target("automation_rule", id, in)
		return c.One("UPDATE automation_rules SET is_active=$2 WHERE id=$1 RETURNING *", id, in.Active)
	})
}
