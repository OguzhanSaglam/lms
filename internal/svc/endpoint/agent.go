package endpoint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kurum/lms/internal/pki"
	p "github.com/kurum/lms/internal/platform"
)

type osInfo struct {
	Type    string `json:"type"`
	Version string `json:"version"`
}

// agentRoutes, agent-gateway'in kullandığı iç uçlardır. Cihaz kimliği gateway'de mTLS ile doğrulanmıştır.
func (s *svc) agentRoutes() {
	s.Internal("POST /internal/v1/enroll", s.enroll)

	s.Internal("POST /internal/v1/devices/{id}/refresh", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in struct {
			AgentVersion string         `json:"agent_version"`
			IP           string         `json:"ip"`
			Versions     map[string]int `json:"last_policy_versions"`
			States       []struct {
				PolicyID string `json:"policy_id"`
				Version  int    `json:"version"`
				State    string `json:"state"`
				Error    string `json:"error"`
			} `json:"policy_states"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		var was, site string
		if err := c.DB().QueryRow(c, "SELECT status,site_id FROM devices WHERE id=$1 FOR UPDATE", id).Scan(&was, &site); err != nil {
			return nil, p.Forbidden("Cihaz kayıtlı değil")
		}
		if _, err := c.Exec("UPDATE devices SET last_seen_at=now(), last_ip=nullif($2,''), agent_version=$3, status=CASE WHEN status='offline' THEN 'active' ELSE status END WHERE id=$1", id, in.IP, in.AgentVersion); err != nil {
			return nil, err
		}
		if was == "offline" {
			if err := s.emitDevice(c, c.DB(), id); err != nil {
				return nil, err
			}
		}
		for _, st := range in.States {
			if !p.IsUUID(st.PolicyID) || (st.State != "compliant" && st.State != "non_compliant") {
				continue
			}
			if len(st.Error) > 1000 {
				st.Error = st.Error[:1000]
			}
			if _, err := c.Exec("UPDATE device_policy_state st SET applied_version=$3, state=$4, error=$5, last_applied_at=now() FROM policies p WHERE p.id=st.policy_id AND st.device_id=$1 AND st.policy_id=$2 AND $3<=p.version", id, st.PolicyID, st.Version, st.State, strings.ToValidUTF8(st.Error, "")); err != nil {
				return nil, err
			}
		}
		if len(in.States) > 0 {
			if err := s.recompute(c, c.DB(), []string{id}); err != nil {
				return nil, err
			}
		}
		pol, err := p.IntoAll[struct {
			ID      string `json:"id"`
			Version int    `json:"version"`
		}](c, c.DB(), "SELECT p.id,p.version FROM device_effective_policies e JOIN policies p ON p.id=e.policy_id WHERE e.device_id=$1", id)
		if err != nil {
			return nil, err
		}
		updates, active := []any{}, []string{}
		for _, x := range pol {
			active = append(active, x.ID)
			if in.Versions[x.ID] < x.Version {
				updates = append(updates, x)
			}
		}
		tasks, err := c.Many("SELECT id,type,state FROM agent_tasks WHERE device_id=$1 AND state NOT IN ('done','failed','expired','cancelled') ORDER BY id", id)
		if err != nil {
			return nil, err
		}
		node, err := s.nodeFor(c, site)
		return map[string]any{"policy_updates": updates, "active_policies": active, "pending_tasks": tasks, "distribution_node": node, "status": was}, err
	})

	s.Internal("GET /internal/v1/devices/{id}/policies", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		b, err := c.Many("SELECT p.id,p.name,p.type,p.version,p.definition FROM device_effective_policies e JOIN policies p ON p.id=e.policy_id WHERE e.device_id=$1 ORDER BY p.id", id)
		return map[string]any{"policies": b}, err
	})

	s.Internal("GET /internal/v1/devices/{id}/tasks", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		if _, err := c.Exec("UPDATE agent_tasks SET state='delivered', updated_at=now() WHERE device_id=$1 AND state='queued'", id); err != nil {
			return nil, err
		}
		b, err := c.Many("SELECT id,type,payload,not_before,deadline FROM agent_tasks WHERE device_id=$1 AND state NOT IN ('done','failed','expired','cancelled') ORDER BY id LIMIT 100", id)
		return map[string]any{"tasks": b}, err
	})

	s.Internal("POST /internal/v1/devices/{id}/tasks/{task}/status", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		tid, err := c.ID("task")
		if err != nil {
			return nil, err
		}
		var in struct {
			State    string          `json:"state"`
			ExitCode *int            `json:"exit_code"`
			Log      string          `json:"log"`
			Error    string          `json:"error"`
			Result   json.RawMessage `json:"result"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		switch in.State {
		case "downloading", "running", "verifying", "done", "failed":
		default:
			return nil, p.Invalid("state", "geçersiz durum")
		}
		if len(in.Log) > 64<<10 { // kuyruğun sonu tanı için en değerli kısımdır
			in.Log = in.Log[len(in.Log)-64<<10:]
		}
		in.Log, in.Error = strings.ToValidUTF8(strings.ReplaceAll(in.Log, "\x00", ""), ""), strings.ToValidUTF8(strings.ReplaceAll(in.Error, "\x00", ""), "")
		var exists bool
		if err := c.DB().QueryRow(c, "SELECT EXISTS(SELECT 1 FROM agent_tasks WHERE id=$1 AND device_id=$2)", tid, id).Scan(&exists); err != nil {
			return nil, err
		}
		if !exists { // başka cihazın görevi hakkında rapor kabul edilmez
			return nil, p.NotFound("Görev")
		}
		// Bitmiş göreve gelen yinelenen rapor sessizce kabul edilir (agent yeniden gönderebilir).
		ts, err := p.IntoAll[p.TaskUpdate](c, c.DB(), `UPDATE agent_tasks SET state=$3, exit_code=coalesce($4,exit_code), log=nullif($5,''), error=nullif($6,''), updated_at=now()
			WHERE id=$1 AND device_id=$2 AND state NOT IN ('done','failed','expired','cancelled') RETURNING id AS task_id,device_id,type,source,source_ref,state,exit_code,coalesce(log,'') AS log,coalesce(error,'') AS error`, tid, id, in.State, in.ExitCode, in.Log, in.Error)
		if err != nil {
			return nil, err
		}
		for _, t := range ts {
			t.Result = in.Result
			if err := c.Emit(p.TopicTaskUpdated, id, t); err != nil {
				return nil, err
			}
			if t.Type == "agent.decommission" && t.State == "done" {
				if _, err := c.Exec("UPDATE devices SET decommissioned_at=now() WHERE id=$1 AND status='retired'", id); err != nil {
					return nil, err
				}
				if err := c.Emit(p.TopicDecommissioned, id, map[string]string{"device_id": id}); err != nil {
					return nil, err
				}
			}
		}
		return map[string]bool{"ok": true}, nil
	})

	// İçerik yalnızca kendisine görev verilmiş cihaza ya da şubesinin dağıtım sunucusuna açılır.
	s.Internal("GET /internal/v1/devices/{id}/content/{hash}", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		h := c.R.PathValue("hash")
		var site string
		if err := c.DB().QueryRow(c, `SELECT d.site_id FROM devices d WHERE d.id=$1 AND EXISTS (SELECT 1 FROM agent_tasks t WHERE t.device_id=d.id AND t.content_hash=$2 AND t.state NOT IN ('done','failed','expired','cancelled'))
			UNION SELECT n.site_id FROM distribution_nodes n WHERE n.id=$1 AND EXISTS (SELECT 1 FROM agent_tasks t JOIN devices d ON d.id=t.device_id WHERE d.site_id=n.site_id AND t.content_hash=$2)`, id, h).Scan(&site); err != nil {
			return nil, p.Forbidden("Bu içerik için görev yok")
		}
		node, err := s.nodeFor(c, site)
		return map[string]any{"distribution_node": node}, err
	})

	s.Internal("GET /internal/v1/sites", func(c *p.Ctx) (any, error) { return c.Many("SELECT id,name,type FROM sites ORDER BY name") })
	s.Internal("GET /internal/v1/nodes/{id}/site", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		return c.One("SELECT site_id FROM distribution_nodes WHERE id=$1", id)
	})
	s.Internal("GET /internal/v1/nodes/{id}/replication", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		return c.One(`SELECT n.window_start,n.window_end,n.bandwidth_kbps, coalesce((SELECT jsonb_agg(DISTINCT t.content_hash) FROM agent_tasks t JOIN devices d ON d.id=t.device_id
			WHERE d.site_id=n.site_id AND t.content_hash IS NOT NULL AND t.state NOT IN ('done','failed','expired','cancelled')),'[]') AS hashes FROM distribution_nodes n WHERE n.id=$1`, id)
	})
	s.Internal("POST /internal/v1/nodes/{id}/report", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		var in struct {
			LanURL   string `json:"lan_url"`
			Cache    int64  `json:"cache_bytes"`
			Capacity int64  `json:"capacity_bytes"`
			Fetched  int64  `json:"fetched_bytes"`
			Served   int64  `json:"served_bytes"`
		}
		if err := c.Body(&in); err != nil {
			return nil, err
		}
		n, err := c.Exec("UPDATE distribution_nodes SET lan_url=coalesce(nullif($2,''),lan_url), cache_bytes=$3, capacity_bytes=$4, fetched_bytes=$5, served_bytes=$6, status='active', last_report_at=now() WHERE id=$1", id, in.LanURL, in.Cache, in.Capacity, in.Fetched, in.Served)
		if err == nil && n == 0 {
			err = p.NotFound("Dağıtım sunucusu")
		}
		return map[string]bool{"ok": true}, err
	})
}

func (s *svc) nodeFor(c *p.Ctx, site string) (any, error) {
	ns, err := c.Many("SELECT n.id,n.lan_url AS url FROM sites s JOIN distribution_nodes n ON n.id=s.distribution_node_id AND n.status='active' WHERE s.id=$1", site)
	if err != nil || len(ns) == 0 {
		return nil, err
	}
	return ns[0], nil
}

func (s *svc) enroll(c *p.Ctx) (any, error) {
	var in struct {
		Code     string   `json:"enrollment_code"`
		Hostname string   `json:"hostname"`
		Serial   string   `json:"serial_number"`
		OS       osInfo   `json:"os_info"`
		CSR      string   `json:"csr_pem"`
		Hosts    []string `json:"hosts"`   // dağıtım sunucusunun LAN adresleri
		LanURL   string   `json:"lan_url"` // dağıtım sunucusunun içerik adresi
		IP       string   `json:"ip"`
	}
	if err := c.Body(&in); err != nil {
		return nil, err
	}
	in.Hostname, in.Serial = strings.TrimSpace(in.Hostname), strings.TrimSpace(in.Serial)
	if in.Hostname == "" || len(in.Hostname) > 253 {
		return nil, p.Invalid("hostname", "zorunlu")
	}
	switch in.OS.Type {
	case "windows", "macos", "linux":
	default:
		return nil, p.Invalid("os_info.type", "windows, macos ya da linux olmalı")
	}
	var cert struct {
		DeviceID string    `json:"device_id"`
		SiteID   string    `json:"site_id"`
		Kind     string    `json:"kind"`
		Cert     string    `json:"certificate_pem"`
		Key      string    `json:"private_key_pem"`
		CA       string    `json:"ca_pem"`
		Serial   string    `json:"serial"`
		NotAfter time.Time `json:"not_after"`
	}
	id, site := p.NewID(), ""
	// Aynı seri no yeniden kaydolursa (ör. disk değişimi) kayıt ve geçmiş korunur, eski sertifikalar iptal edilir.
	if in.Serial != "" {
		_ = c.DB().QueryRow(c, "SELECT id,site_id FROM devices WHERE serial_number=$1 AND status<>'retired' ORDER BY id DESC LIMIT 1 FOR UPDATE", in.Serial).Scan(&id, &site)
	}
	req := map[string]any{"code": in.Code, "device_id": id, "csr_pem": in.CSR, "expected_site_id": site, "hosts": append([]string{in.Hostname}, in.Hosts...)}
	err := s.Call(c, "identity", "POST", "/internal/v1/certificates", req, &cert)
	if pr, _ := p.AsProblem(err); err != nil && pr.Status == 409 && site != "" {
		id, site = p.NewID(), ""
		req["device_id"], req["expected_site_id"] = id, ""
		err = s.Call(c, "identity", "POST", "/internal/v1/certificates", req, &cert)
	}
	if err != nil {
		return nil, err
	}
	if err = s.register(c, id, site != "", in.Hostname, in.Serial, in.OS, in.LanURL, in.IP, cert.SiteID, cert.Kind, cert.Serial, cert.NotAfter); err != nil {
		// Kayıt tamamlanamadıysa üretilen sertifika geçerli kalmasın.
		if e := s.Call(context.WithoutCancel(c), "identity", "POST", "/internal/v1/certificates/revoke", map[string]string{"device_id": id, "reason": "enroll_failed"}, nil); e != nil {
			s.Log.ErrorContext(c, "yarım kalan kaydın sertifikası iptal edilemedi", "device_id", id, "err", e)
		}
		return nil, err
	}
	if site != "" {
		if err := s.Call(c, "identity", "POST", "/internal/v1/certificates/revoke", map[string]string{"device_id": id, "except_serial": cert.Serial, "reason": "reenrolled"}, nil); err != nil {
			return nil, err
		}
	}
	c.Status(201)
	out := map[string]any{"device_id": id, "kind": cert.Kind, "certificate_pem": cert.Cert, "ca_pem": cert.CA,
		"agent_config": map[string]any{"refresh_interval_sec": int(s.Cfg.Dur("REFRESH_INTERVAL", 90*time.Minute).Seconds()), "site_id": cert.SiteID}}
	if cert.Key != "" {
		out["private_key_pem"] = cert.Key
	}
	return out, nil
}

func (s *svc) register(c *p.Ctx, id string, again bool, host, serial string, os osInfo, lan, ip, site, kind, certSerial string, exp time.Time) error {
	if kind == pki.KindNode {
		if !strings.HasPrefix(lan, "https://") {
			return p.Invalid("lan_url", "https:// ile başlayan yerel ağ adresi gerekli")
		}
		if _, err := c.Exec("INSERT INTO distribution_nodes(id,site_id,hostname,lan_url,last_report_at) VALUES($1,$2,$3,$4,now())", id, site, host, lan); err != nil {
			return err
		}
		_, err := c.Exec("UPDATE sites SET distribution_node_id=$2 WHERE id=$1", site, id)
		return err
	}
	if _, err := c.Exec(`INSERT INTO devices(id,hostname,serial_number,os_type,os_version,site_id,last_seen_at,last_ip,certificate_serial,certificate_expires_at) VALUES($1,$2,$3,$4,$5,$6,now(),nullif($7,''),$8,$9)
		ON CONFLICT (id) DO UPDATE SET hostname=excluded.hostname, os_type=excluded.os_type, os_version=excluded.os_version, status='active', last_seen_at=now(), certificate_serial=excluded.certificate_serial, certificate_expires_at=excluded.certificate_expires_at, updated_at=now()`,
		id, host, serial, os.Type, os.Version, site, ip, certSerial, exp); err != nil {
		return err
	}
	if err := s.recalcGroups(c, c.DB(), []string{id}); err != nil {
		return err
	}
	if err := s.syncPolicyState(c, c.DB(), []string{id}); err != nil {
		return err
	}
	if err := s.emitDevice(c, c.DB(), id); err != nil {
		return err
	}
	return c.Emit(p.TopicEnrolled, id, map[string]any{"device_id": id, "hostname": host, "site_id": site, "serial_number": serial, "os_type": os.Type, "reenrolled": again})
}

// ---- Envanter ----

type software struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	InstallDate string `json:"install_date,omitempty"`
	Source      string `json:"source"`
}

func (s *svc) onInventory(ctx context.Context, q p.Querier, e *p.Event) error {
	var in struct {
		DeviceID   string          `json:"device_id"`
		CapturedAt time.Time       `json:"captured_at"`
		Hardware   json.RawMessage `json:"hardware"`
		OS         json.RawMessage `json:"os"`
		Network    json.RawMessage `json:"network"`
		Software   []software      `json:"software"`
		Users      []struct {
			Username  string     `json:"username"`
			LastLogon *time.Time `json:"last_logon_at"`
			Primary   bool       `json:"is_primary"`
		} `json:"users"`
	}
	if err := e.Decode(&in); err != nil {
		return err
	}
	var hostname, status string
	if err := q.QueryRow(ctx, "SELECT hostname,status FROM devices WHERE id=$1 FOR UPDATE", in.DeviceID).Scan(&hostname, &status); err != nil || status == "retired" {
		if err == pgx.ErrNoRows {
			return nil
		}
		return err
	}
	if in.CapturedAt.IsZero() || in.CapturedAt.After(time.Now().Add(time.Hour)) {
		in.CapturedAt = e.OccurredAt
	}
	hash := func(v any) string { b, _ := json.Marshal(v); h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	obj := func(r json.RawMessage) string {
		if len(r) == 0 || string(r) == "null" {
			return "{}"
		}
		return string(r)
	}
	swHash := hash(in.Software)
	full := hash([]any{in.Hardware, in.OS, in.Network, in.Users, swHash})
	var prevFull, prevSW string
	var prevAt time.Time
	err := q.QueryRow(ctx, "SELECT content_hash,software_hash,captured_at FROM inventory_snapshots WHERE device_id=$1 ORDER BY captured_at DESC LIMIT 1", in.DeviceID).Scan(&prevFull, &prevSW, &prevAt)
	if err != nil && err != pgx.ErrNoRows {
		return err
	}
	if prevFull == full || in.CapturedAt.Before(prevAt) { // aynı ya da gecikmiş snapshot
		return nil
	}
	if _, err := q.Exec(ctx, "INSERT INTO inventory_snapshots(id,device_id,captured_at,content_hash,hardware_json,os_json,network_json,software_hash) VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7::jsonb,$8) ON CONFLICT DO NOTHING",
		p.NewID(), in.DeviceID, in.CapturedAt, full, obj(in.Hardware), obj(in.OS), obj(in.Network), swHash); err != nil {
		return err
	}
	if _, err := q.Exec(ctx, "DELETE FROM inventory_snapshots WHERE device_id=$1 AND id NOT IN (SELECT id FROM inventory_snapshots WHERE device_id=$1 ORDER BY captured_at DESC LIMIT 10)", in.DeviceID); err != nil {
		return err
	}
	changed := []string{"hardware"}
	if swHash != prevSW {
		changed = append(changed, "software")
		names, vers, pubs, dates, srcs, ids := []string{}, []string{}, []string{}, []*string{}, []string{}, []string{}
		seen := map[string]bool{}
		for _, x := range in.Software {
			x.Name = strings.TrimSpace(strings.ToValidUTF8(x.Name, ""))
			if x.Name == "" || seen[x.Name] {
				continue
			}
			seen[x.Name] = true
			var d *string
			if _, err := time.Parse("2006-01-02", x.InstallDate); err == nil {
				d = &x.InstallDate
			}
			ids, names, vers, pubs, dates, srcs = append(ids, p.NewID()), append(names, x.Name), append(vers, x.Version), append(pubs, x.Publisher), append(dates, d), append(srcs, x.Source)
		}
		if _, err := q.Exec(ctx, "DELETE FROM device_software WHERE device_id=$1 AND NOT name=ANY($2)", in.DeviceID, names); err != nil {
			return err
		}
		if _, err := q.Exec(ctx, `INSERT INTO device_software(id,device_id,name,version,publisher,install_date,source) SELECT u.id,$1,u.n,u.v,u.p,u.d::date,u.s FROM unnest($2::uuid[],$3::text[],$4::text[],$5::text[],$6::text[],$7::text[]) AS u(id,n,v,p,d,s)
			ON CONFLICT (device_id,name) DO UPDATE SET version=excluded.version, publisher=excluded.publisher, install_date=excluded.install_date, source=excluded.source, updated_at=now()`, in.DeviceID, ids, names, vers, pubs, dates, srcs); err != nil {
			return err
		}
	}
	var primary *string
	if _, err := q.Exec(ctx, "DELETE FROM device_users WHERE device_id=$1", in.DeviceID); err != nil {
		return err
	}
	for _, u := range in.Users {
		if u.Username == "" {
			continue
		}
		if u.Primary {
			primary = &u.Username
		}
		if _, err := q.Exec(ctx, "INSERT INTO device_users VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", in.DeviceID, u.Username, u.LastLogon, u.Primary); err != nil {
			return err
		}
	}
	var o struct {
		Version  string `json:"version"`
		Hostname string `json:"hostname"`
	}
	_ = json.Unmarshal([]byte(obj(in.OS)), &o)
	if _, err := q.Exec(ctx, "UPDATE devices SET primary_user=$2, os_version=coalesce(nullif($3,''),os_version), hostname=coalesce(nullif($4,''),hostname), updated_at=now() WHERE id=$1", in.DeviceID, primary, o.Version, o.Hostname); err != nil {
		return err
	}
	if err := s.emitDevice(ctx, q, in.DeviceID); err != nil {
		return err
	}
	if err := s.recalcGroups(ctx, q, []string{in.DeviceID}); err != nil {
		return err
	}
	return p.Emit(ctx, q, p.TopicInventoryUpdated, in.DeviceID, map[string]any{"device_id": in.DeviceID, "hostname": hostname, "changed_fields": changed, "software": in.Software})
}

// ---- Görev kuyruğu ----

func (s *svc) onTaskRequested(ctx context.Context, q p.Querier, e *p.Event) error {
	var t p.TaskRequest
	if err := e.Decode(&t); err != nil {
		return err
	}
	return s.insertTask(ctx, q, t)
}

func (s *svc) insertTask(ctx context.Context, q p.Querier, t p.TaskRequest) error {
	var status string
	err := q.QueryRow(ctx, "SELECT status FROM devices WHERE id=$1", t.DeviceID).Scan(&status)
	if err != nil && err != pgx.ErrNoRows {
		return err
	}
	if err == pgx.ErrNoRows || (status == "retired" && t.Type != "agent.decommission") {
		return p.Emit(ctx, q, p.TopicTaskUpdated, t.DeviceID, p.TaskUpdate{TaskID: t.ID, DeviceID: t.DeviceID, Type: t.Type, Source: t.Source, SourceRef: t.SourceRef, State: "failed", Error: s.Cfg.Tr("Cihaz kayıtlı ya da aktif değil")})
	}
	b, err := json.Marshal(t.Payload)
	if err != nil {
		return err
	}
	var c struct {
		Hash string `json:"content_hash"`
	}
	_ = json.Unmarshal(b, &c)
	if _, err := q.Exec(ctx, "INSERT INTO agent_tasks(id,device_id,type,payload,content_hash,source,source_ref,not_before,deadline) VALUES($1,$2,$3,$4::jsonb,nullif($5,''),$6,$7,$8,$9) ON CONFLICT DO NOTHING",
		t.ID, t.DeviceID, t.Type, string(b), c.Hash, t.Source, t.SourceRef, t.NotBefore, t.Deadline); err != nil {
		return err
	}
	spread := 60
	if t.Urgent || t.Type == "agent.decommission" {
		spread = 0
	}
	return p.EmitNotify(ctx, q, p.Notify{DeviceIDs: []string{t.DeviceID}, Type: "task_available", SpreadSec: spread})
}

// closeTasks, koşula uyan açık görevleri kapatır ve kaynak servise bildirir.
func (s *svc) closeTasks(ctx context.Context, q p.Querier, where, state, reason string, args ...any) error {
	args = append(args, state, reason)
	n := len(args)
	ts, err := p.IntoAll[p.TaskUpdate](ctx, q, "UPDATE agent_tasks SET state=$"+itoa(n-1)+", error=$"+itoa(n)+", updated_at=now() WHERE state NOT IN ('done','failed','expired','cancelled') AND "+where+
		" RETURNING id AS task_id,device_id,type,source,source_ref,state,error", args...)
	if err != nil {
		return err
	}
	for _, t := range ts {
		if err := p.Emit(ctx, q, p.TopicTaskUpdated, t.DeviceID, t); err != nil {
			return err
		}
	}
	return nil
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

func (s *svc) onTaskCancelled(ctx context.Context, q p.Querier, e *p.Event) error {
	var in struct {
		TaskIDs []string `json:"task_ids"`
	}
	if err := e.Decode(&in); err != nil {
		return err
	}
	return s.closeTasks(ctx, q, "id=ANY($1) AND source=$2 AND state IN ('queued','delivered')", "cancelled", s.Cfg.Tr("Yönetici iptal etti"), in.TaskIDs, e.Source)
}

func (s *svc) expireTasks(ctx context.Context) error {
	return s.Tx(ctx, func(tx pgx.Tx) error {
		return s.closeTasks(ctx, tx, "deadline<now()", "expired", s.Cfg.Tr("Süresi içinde tamamlanmadı"))
	})
}
