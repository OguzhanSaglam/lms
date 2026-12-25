package platform

import (
	"context"
	"encoding/json"
	"time"
)

// DeviceRef, cihaz kaydının diğer servislerdeki salt-okunur izdüşümüdür.
type DeviceRef struct {
	DeviceID     string   `json:"device_id"`
	Hostname     string   `json:"hostname"`
	SiteID       string   `json:"site_id"`
	GroupIDs     []string `json:"group_ids"`
	OSType       string   `json:"os_type"`
	OSVersion    string   `json:"os_version"`
	Status       string   `json:"status"`
	SerialNumber string   `json:"serial_number"`
}

// TrackDevices, cihaz izdüşümünü olaylardan günceller. Kapsam (scope) denetimi buna dayanır.
func (a *App) TrackDevices(onChange func(ctx context.Context, q Querier, d DeviceRef) error) {
	a.On(TopicDeviceUpdated, func(ctx context.Context, q Querier, e *Event) error {
		var d DeviceRef
		if err := e.Decode(&d); err != nil {
			return err
		}
		if d.GroupIDs == nil {
			d.GroupIDs = []string{}
		}
		if _, err := q.Exec(ctx, `INSERT INTO device_refs(device_id,hostname,site_id,group_ids,os_type,os_version,status,serial_number,updated_at)
			VALUES($1,$2,nullif($3,'')::uuid,$4::uuid[],$5,$6,$7,$8,$9) ON CONFLICT (device_id) DO UPDATE SET hostname=excluded.hostname,
			site_id=excluded.site_id, group_ids=excluded.group_ids, os_type=excluded.os_type, os_version=excluded.os_version,
			status=excluded.status, serial_number=excluded.serial_number, updated_at=excluded.updated_at`,
			d.DeviceID, d.Hostname, d.SiteID, d.GroupIDs, d.OSType, d.OSVersion, d.Status, d.SerialNumber, e.OccurredAt); err != nil {
			return err
		}
		if onChange != nil {
			return onChange(ctx, q, d)
		}
		return nil
	})
}

// Device, cihazı bulur ve isteğin yetki kapsamında olduğunu doğrular.
func (c *Ctx) Device(id string) (*DeviceRef, error) {
	if !IsUUID(id) {
		return nil, Invalid("device_id", "geçerli bir cihaz kimliği olmalı")
	}
	var d DeviceRef
	if err := c.Into(&d, "SELECT * FROM device_refs WHERE device_id=$1", id); err != nil {
		if p, internal := AsProblem(err); !internal && p.Status == 404 {
			return nil, NotFound("Cihaz")
		}
		return nil, err
	}
	return &d, c.RequireScope(d.SiteID, d.GroupIDs)
}

// Target, toplu işlemlerin hedef seçimidir.
type Target struct {
	Type string   `json:"type"` // all | site | group | device
	IDs  []string `json:"ids"`
	OS   string   `json:"os_type,omitempty"`
}

// Resolve, hedefi kapsam denetimiyle birlikte aktif cihaz listesine çevirir.
// Kullanıcının kapsamı dışındaki açık hedefler reddedilir; "all" kapsamla sınırlanır.
func (c *Ctx) Resolve(t Target) ([]DeviceRef, error) {
	sql, args := "SELECT * FROM device_refs WHERE status <> 'retired'", []any{}
	add := func(v any) string { args = append(args, v); return "$" + itoa(len(args)) }
	for _, id := range t.IDs {
		if !IsUUID(id) {
			return nil, Invalid("target.ids", "geçersiz kimlik")
		}
	}
	if t.Type != "all" && len(t.IDs) == 0 {
		return nil, Invalid("target.ids", "en az bir hedef seçin")
	}
	switch t.Type {
	case "all":
		if all, sites, groups := c.P.Scopes(c.Perm); !all {
			sql += " AND (site_id = ANY(" + add(sites) + "::uuid[]) OR group_ids && " + add(groups) + "::uuid[])"
		}
	case "site":
		for _, id := range t.IDs {
			if err := c.RequireScope(id, nil); err != nil {
				return nil, err
			}
		}
		sql += " AND site_id = ANY(" + add(t.IDs) + "::uuid[])"
	case "group":
		sql += " AND group_ids && " + add(t.IDs) + "::uuid[]"
	case "device":
		sql += " AND device_id = ANY(" + add(t.IDs) + "::uuid[])"
	default:
		return nil, Invalid("target.type", "all, site, group ya da device olmalı")
	}
	if t.OS != "" {
		sql += " AND os_type = " + add(t.OS)
	}
	ds, err := IntoAll[DeviceRef](c, c.DB(), sql+" ORDER BY device_id", args...)
	if err != nil {
		return nil, err
	}
	for _, d := range ds {
		if err := c.RequireScope(d.SiteID, d.GroupIDs); err != nil {
			return nil, err
		}
	}
	if len(ds) == 0 {
		return nil, Invalid("target", "hedefle eşleşen aktif cihaz yok")
	}
	return ds, nil
}

// ---- Agent görevleri ----

// TaskRequest, bir servisin agent'a iletilmek üzere endpoint-core'a bıraktığı görevdir.
type TaskRequest struct {
	ID        string     `json:"id"`
	DeviceID  string     `json:"device_id"`
	Type      string     `json:"type"`
	Payload   any        `json:"payload"`
	Source    string     `json:"source"`
	SourceRef string     `json:"source_ref"`
	NotBefore *time.Time `json:"not_before,omitempty"`
	Deadline  *time.Time `json:"deadline,omitempty"`
	Urgent    bool       `json:"urgent"`
}

// TaskUpdate, görev durumunun kaynağı olan servise dönen bildirimdir.
type TaskUpdate struct {
	TaskID    string          `json:"task_id"`
	DeviceID  string          `json:"device_id"`
	Type      string          `json:"type"`
	Source    string          `json:"source"`
	SourceRef string          `json:"source_ref"`
	State     string          `json:"state"`
	ExitCode  *int            `json:"exit_code"`
	Log       string          `json:"log"`
	Error     string          `json:"error"`
	Result    json.RawMessage `json:"result,omitempty"`
}

func (u TaskUpdate) Terminal() bool {
	return u.State == "done" || u.State == "failed" || u.State == "expired" || u.State == "cancelled"
}

// RequestTask görevi olay olarak kuyruğa bırakır ve görev kimliğini döndürür.
func (a *App) RequestTask(ctx context.Context, q Querier, t TaskRequest) (string, error) {
	if t.ID == "" {
		t.ID = NewID()
	}
	t.Source = a.Name
	return t.ID, Emit(ctx, q, TopicTaskRequested, t.DeviceID, t)
}

// OnTaskUpdate, yalnızca bu servisin açtığı görevlerin sonuçlarını işler.
func (a *App) OnTaskUpdate(h func(ctx context.Context, q Querier, u TaskUpdate) error) {
	a.On(TopicTaskUpdated, func(ctx context.Context, q Querier, e *Event) error {
		var u TaskUpdate
		if err := e.Decode(&u); err != nil {
			return err
		}
		if u.Source != a.Name {
			return nil
		}
		return h(ctx, q, u)
	})
}
