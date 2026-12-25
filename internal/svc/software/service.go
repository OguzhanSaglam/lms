// Package software: paket deposu ve yazılım dağıtımı.
package software

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	p "github.com/kurum/lms/internal/platform"
)

//go:embed migrations/*.sql
var migrations embed.FS

var Service = p.Service{Name: "software", Migrations: migrations, Init: initService}

type svc struct {
	*p.App
	s3 *p.S3
}

func initService(ctx context.Context, a *p.App) error {
	s := &svc{App: a}
	var err error
	if s.s3, err = a.S3(); err != nil {
		return err
	}
	if err := s.s3.EnsureBucket(ctx); err != nil {
		return err
	}
	if a.Cfg["CLAMAV_ADDR"] == "" && !a.Cfg.Bool("ALLOW_UNSCANNED_PACKAGES", false) {
		a.Log.Warn("CLAMAV_ADDR tanımlı değil: paket yükleme kapalı")
	}
	a.TrackDevices(nil)
	a.OnTaskUpdate(s.onTask)
	s.routes()
	return nil
}

var magic = map[string][][]byte{"msi": {{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}}, "exe": {[]byte("MZ")}, "pkg": {[]byte("xar!")}, "deb": {[]byte("!<arch>\n")}, "rpm": {{0xED, 0xAB, 0xEE, 0xDB}},
	"agent": {[]byte("MZ"), []byte("\x7fELF"), {0xCF, 0xFA, 0xED, 0xFE}}}

func typeMatches(typ string, head []byte) bool {
	if typ == "script" {
		return bytes.HasPrefix(head, []byte("#!")) || (utf8.Valid(bytes.TrimRight(head, "\x80\xbf\xc0\xff")) && !bytes.ContainsRune(head, 0))
	}
	for _, m := range magic[typ] {
		if bytes.HasPrefix(head, m) {
			return true
		}
	}
	return false
}

// scan, dosyayı ClamAV'a INSTREAM ile gönderir. Tarayıcı yoksa ya da ulaşılamıyorsa yükleme reddedilir.
func (s *svc) scan(ctx context.Context, f io.Reader) (string, error) {
	addr := s.Cfg["CLAMAV_ADDR"]
	if addr == "" {
		if s.Cfg.Bool("ALLOW_UNSCANNED_PACKAGES", false) {
			return "skipped", nil
		}
		return "", p.Unavailable("Zararlı yazılım tarayıcısı tanımlı değil, paket kabul edilmedi")
	}
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", p.Unavailable("Zararlı yazılım tarayıcısına ulaşılamıyor, paket kabul edilmedi")
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Minute))
	if _, err := io.WriteString(c, "zINSTREAM\x00"); err != nil {
		return "", err
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			var l [4]byte
			binary.BigEndian.PutUint32(l[:], uint32(n))
			if _, e := c.Write(append(l[:], buf[:n]...)); e != nil {
				return "", p.Unavailable("Zararlı yazılım taraması tamamlanamadı")
			}
		}
		if err == io.EOF {
			break
		} else if err != nil {
			return "", err
		}
	}
	if _, err := c.Write([]byte{0, 0, 0, 0}); err != nil {
		return "", err
	}
	r, err := io.ReadAll(io.LimitReader(c, 4096))
	res := strings.TrimRight(string(r), "\x00\n")
	switch {
	case err != nil:
		return "", err
	case strings.HasSuffix(res, " FOUND"):
		return "", p.NewProblem(422, "malware", "Zararlı yazılım bulundu", "Dosya reddedildi, içinde zararlı yazılım var: "+strings.TrimSuffix(strings.TrimPrefix(res, "stream: "), " FOUND"))
	case strings.HasSuffix(res, "OK"):
		return "clean", nil
	}
	return "", p.Unavailable("Zararlı yazılım taraması sonuç vermedi")
}

const pkgSQL = "SELECT v.id,v.package_id,k.name,k.vendor,k.type,v.version,v.file_name,v.content_hash,v.size,v.install_args,v.uninstall_args,v.detection_rule,v.scan_status,v.created_by,v.created_at FROM package_versions v JOIN packages k ON k.id=v.package_id WHERE v.deleted_at IS NULL"
const depSQL = `SELECT d.*, k.name AS package_name, v.version, (SELECT count(*) FROM task_executions WHERE deployment_id=d.id) AS total, (SELECT count(*) FROM task_executions WHERE deployment_id=d.id AND state='done') AS succeeded,
	(SELECT count(*) FROM task_executions WHERE deployment_id=d.id AND state IN ('failed','expired')) AS failed FROM deployment_tasks d JOIN package_versions v ON v.id=d.package_version_id JOIN packages k ON k.id=v.package_id WHERE true`

func (s *svc) routes() {
	s.Read("GET /api/v1/packages", "software.read", func(c *p.Ctx) (any, error) {
		return c.Query(pkgSQL).Eq("type", "k.type").Search("search", "k.name", "k.vendor").Page()
	})
	s.Write("POST /api/v1/packages", "software.manage", "software.package.upload", s.upload)
	s.Write("DELETE /api/v1/packages/{id}", "software.manage", "software.package.delete", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		c.Target("package", id, nil)
		if err := c.RequireGlobal(); err != nil {
			return nil, err
		}
		return c.One("UPDATE package_versions SET deleted_at=now() WHERE id=$1 AND deleted_at IS NULL RETURNING id", id)
	})
	s.Read("GET /api/v1/software-deployments", "software.read", func(c *p.Ctx) (any, error) {
		q := c.Query(depSQL).Eq("status", "d.status")
		if all, sites, groups := c.P.Scopes(c.Perm); !all {
			q.And("EXISTS (SELECT 1 FROM task_executions e JOIN device_refs r ON r.device_id=e.device_id WHERE e.deployment_id=d.id AND (r.site_id=ANY(" + q.Arg(sites) + "::uuid[]) OR r.group_ids && " + q.Arg(groups) + "::uuid[]))")
		}
		return q.Page()
	})
	s.Read("GET /api/v1/software-deployments/{id}/targets", "software.read", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		return c.Query("SELECT e.id,e.device_id,r.hostname,e.state,e.attempts,e.exit_code,e.error,e.log,e.started_at,e.finished_at FROM task_executions e JOIN device_refs r ON r.device_id=e.device_id WHERE e.deployment_id=$1", id).Eq("state", "e.state").Scope("r.site_id", "r.group_ids").Page()
	})
	s.Write("POST /api/v1/software-deployments", "software.manage", "software.deployment.create", s.deploy)
	s.Write("POST /api/v1/software-deployments/{id}/{action}", "software.manage", "software.deployment.control", func(c *p.Ctx) (any, error) {
		id, err := c.ID("id")
		if err != nil {
			return nil, err
		}
		act := c.R.PathValue("action")
		c.Target("software_deployment", id, map[string]string{"action": act})
		if all, sites, groups := c.P.Scopes(c.Perm); !all {
			var out int
			if err := c.DB().QueryRow(c, "SELECT count(*) FROM task_executions e JOIN device_refs d ON d.device_id=e.device_id WHERE e.deployment_id=$1 AND NOT (coalesce(d.site_id=ANY($2::uuid[]),false) OR d.group_ids && $3::uuid[])", id, sites, groups).Scan(&out); err != nil || out > 0 {
				if err == nil {
					err = p.Forbidden("Dağıtım, yetki kapsamınızın dışındaki cihazları içeriyor")
				}
				return nil, err
			}
		}
		switch act {
		case "cancel":
			var ids []string
			if err := c.DB().QueryRow(c, "SELECT coalesce(array_agg(task_id::text),'{}') FROM task_executions WHERE deployment_id=$1 AND state='pending'", id).Scan(&ids); err != nil {
				return nil, err
			}
			if err := c.Emit(p.TopicTaskCancelled, id, map[string]any{"task_ids": ids}); err != nil {
				return nil, err
			}
			if _, err := c.Exec("UPDATE deployment_tasks SET status='cancelled', updated_at=now() WHERE id=$1 AND status IN ('scheduled','running')", id); err != nil {
				return nil, err
			}
		case "retry":
			rows, err := p.IntoAll[struct{ ID string }](c, c.DB(), "UPDATE task_executions SET state='pending', attempts=0, error='', finished_at=NULL WHERE deployment_id=$1 AND state IN ('failed','expired') RETURNING id", id)
			if err != nil {
				return nil, err
			}
			if _, err := c.Exec("UPDATE deployment_tasks SET status='running', updated_at=now() WHERE id=$1", id); err != nil {
				return nil, err
			}
			for _, r := range rows {
				if err := s.dispatch(c, c.DB(), r.ID, 0, len(rows) <= smallTarget); err != nil {
					return nil, err
				}
			}
		default:
			return nil, p.NotFound("İşlem")
		}
		return c.One(depSQL+" AND d.id=$1", id)
	})
}

func (s *svc) upload(c *p.Ctx) (any, error) {
	if err := c.RequireGlobal(); err != nil {
		return nil, err
	}
	mr, err := c.R.MultipartReader()
	if err != nil {
		return nil, p.BadRequest("Çok parçalı form gerekli")
	}
	f, err := os.CreateTemp(s.Cfg.Str("UPLOAD_DIR", ""), "pkg-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	v, name := map[string]string{}, ""
	h, size := sha256.New(), int64(0)
	limit := int64(s.Cfg.Int("MAX_PACKAGE_MB", 4096)) << 20
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		} else if err != nil {
			return nil, p.BadRequest("Yükleme yarıda kesildi")
		}
		if part.FormName() != "file" {
			b, err := io.ReadAll(io.LimitReader(part, 16<<10))
			if err != nil {
				return nil, err
			}
			v[part.FormName()] = strings.TrimSpace(string(b))
			continue
		}
		name = filepath.Base(strings.ReplaceAll(part.FileName(), "\\", "/"))
		if size, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(part, limit+1)); err != nil {
			return nil, p.BadRequest("Yükleme yarıda kesildi")
		}
		if size > limit {
			return nil, p.NewProblem(413, "too-large", "Dosya çok büyük", fmt.Sprintf("En fazla %d MB", limit>>20))
		}
	}
	if size == 0 {
		return nil, p.Invalid("file", "dosya seçin")
	}
	for _, k := range []string{"name", "version", "type"} {
		if v[k] == "" {
			return nil, p.Invalid(k, "zorunlu")
		}
	}
	head := make([]byte, 512)
	n, _ := f.ReadAt(head, 0)
	if _, ok := magic[v["type"]]; (!ok && v["type"] != "script") || !typeMatches(v["type"], head[:n]) {
		return nil, p.Invalid("file", "dosya içeriği seçilen paket türüyle uyuşmuyor")
	}
	det := v["detection_rule"]
	if det == "" {
		det = "{}"
	}
	if !json.Valid([]byte(det)) {
		return nil, p.Invalid("detection_rule", "JSON değil")
	}
	hash := hex.EncodeToString(h.Sum(nil))
	if v["type"] == "agent" { // yalnızca çevrimdışı tutulan anahtarla imzalanmış agent sürümü kabul edilir
		if det, err = s.agentRelease(v, hash); err != nil {
			return nil, err
		}
	}
	if _, err := f.Seek(0, 0); err != nil {
		return nil, err
	}
	st, err := s.scan(c, f)
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, 0); err != nil {
		return nil, err
	}
	if err := s.s3.Put(c, p.ContentKey(hash), f, size, hash); err != nil {
		s.Log.ErrorContext(c, "paket depoya yazılamadı", "err", err)
		return nil, p.Unavailable("Paket deposuna yazılamadı")
	}
	id := p.NewID()
	c.Target("package", id, map[string]any{"name": v["name"], "version": v["version"], "sha256": hash, "size": size, "scan": st})
	var pid string
	if err := c.DB().QueryRow(c, "INSERT INTO packages(id,name,vendor,type) VALUES($1,$2,$3,$4) ON CONFLICT (name,type) DO UPDATE SET vendor=CASE WHEN excluded.vendor<>'' THEN excluded.vendor ELSE packages.vendor END RETURNING id", p.NewID(), v["name"], v["vendor"], v["type"]).Scan(&pid); err != nil {
		return nil, err
	}
	if _, err := c.Exec("INSERT INTO package_versions(id,package_id,version,file_name,content_hash,size,install_args,uninstall_args,detection_rule,scan_status,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11)",
		id, pid, v["version"], name, hash, size, v["install_args"], v["uninstall_args"], det, st, c.P.Email); err != nil {
		return nil, err
	}
	c.Status(201)
	return c.One(pkgSQL+" AND v.id=$1", id)
}

func (s *svc) agentRelease(v map[string]string, hash string) (string, error) {
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s.Cfg["AGENT_UPDATE_PUBLIC_KEY"]))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", p.Unavailable("AGENT_UPDATE_PUBLIC_KEY tanımlı değil, agent sürümü kabul edilmedi")
	}
	sig, err := base64.StdEncoding.DecodeString(v["signature"])
	if err != nil || !ed25519.Verify(pub, p.AgentUpdateMessage(v["platform"], v["version"], hash), sig) {
		return "", p.Invalid("signature", "imza bu dosya, sürüm ve platform için geçerli değil")
	}
	b, err := json.Marshal(map[string]string{"platform": v["platform"], "signature": v["signature"]})
	return string(b), err
}

// smallTarget: bu sayıya kadar cihaz hedeflendiğinde yük yayma beklemesi uygulanmaz, kurulum hemen başlar.
const smallTarget = 20

var osFor = map[string][]string{"msi": {"windows"}, "exe": {"windows"}, "pkg": {"macos"}, "deb": {"linux"}, "rpm": {"linux"}, "script": {"windows", "macos", "linux"}}

func (s *svc) deploy(c *p.Ctx) (any, error) {
	in := struct {
		Name      string     `json:"name"`
		Version   string     `json:"package_version_id"`
		Action    string     `json:"action"`
		Target    p.Target   `json:"target"`
		NotBefore *time.Time `json:"not_before"`
		Window    p.Window   `json:"maintenance_window"`
		Reboot    string     `json:"reboot_policy"`
		Notify    *bool      `json:"notify_user"`
	}{Action: "install", Reboot: "window"}
	if err := c.Body(&in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Name) == "" {
		return nil, p.Invalid("name", "zorunlu")
	}
	if err := in.Window.Validate(); err != nil {
		return nil, err
	}
	if !p.IsUUID(in.Version) {
		return nil, p.Invalid("package_version_id", "paket seçin")
	}
	var typ, plat string
	if err := c.DB().QueryRow(c, "SELECT k.type,coalesce(v.detection_rule->>'platform','') FROM package_versions v JOIN packages k ON k.id=v.package_id WHERE v.id=$1 AND v.deleted_at IS NULL", in.Version).Scan(&typ, &plat); err != nil {
		return nil, err
	}
	oses := osFor[typ]
	if typ == "agent" {
		o, _, _ := strings.Cut(plat, "/")
		if o == "darwin" {
			o = "macos"
		}
		if oses = []string{o}; in.Action != "install" {
			return nil, p.Invalid("action", "agent bu yolla kaldırılamaz; cihazı kayıttan çıkarın")
		}
	}
	ds, err := c.Resolve(in.Target)
	if err != nil {
		return nil, err
	}
	id, notify := p.NewID(), in.Notify == nil || *in.Notify
	if _, err := c.Exec("INSERT INTO deployment_tasks(id,name,package_version_id,action,not_before,maintenance_window,reboot_policy,notify_user,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)", id, in.Name, in.Version, in.Action, in.NotBefore, in.Window, in.Reboot, notify, c.P.Email); err != nil {
		return nil, err
	}
	n := 0
	for _, d := range ds {
		match := false
		for _, o := range oses {
			match = match || o == d.OSType
		}
		if !match {
			continue
		}
		eid := p.NewID()
		if _, err := c.Exec("INSERT INTO task_executions(id,deployment_id,device_id,task_id,attempts) VALUES($1,$2,$3,$4,0)", eid, id, d.DeviceID, p.NewID()); err != nil {
			return nil, err
		}
		if err := s.dispatch(c, c.DB(), eid, 0, len(ds) <= smallTarget); err != nil {
			return nil, err
		}
		n++
	}
	if n == 0 {
		return nil, p.Invalid("target", "bu paket türünü kurabilecek cihaz yok")
	}
	c.Target("software_deployment", id, map[string]any{"name": in.Name, "package_version_id": in.Version, "action": in.Action, "devices": n, "target": in.Target})
	c.Status(201)
	return c.One(depSQL+" AND d.id=$1", id)
}

func (s *svc) dispatch(ctx context.Context, q p.Querier, exec string, delay time.Duration, urgent bool) error {
	var x struct {
		Dep       string          `json:"deployment_id"`
		Device    string          `json:"device_id"`
		Action    string          `json:"action"`
		NotBefore *time.Time      `json:"not_before"`
		Window    json.RawMessage `json:"maintenance_window"`
		Reboot    string          `json:"reboot_policy"`
		Notify    bool            `json:"notify_user"`
		Type      string          `json:"type"`
		Name      string          `json:"name"`
		Version   string          `json:"version"`
		File      string          `json:"file_name"`
		Hash      string          `json:"content_hash"`
		Install   string          `json:"install_args"`
		Uninstall string          `json:"uninstall_args"`
		Detection json.RawMessage `json:"detection_rule"`
	}
	if err := p.Into(ctx, q, &x, "SELECT e.deployment_id,e.device_id,d.action,d.not_before,d.maintenance_window,d.reboot_policy,d.notify_user,k.type,k.name,v.version,v.file_name,v.content_hash,v.install_args,v.uninstall_args,v.detection_rule FROM task_executions e JOIN deployment_tasks d ON d.id=e.deployment_id JOIN package_versions v ON v.id=d.package_version_id JOIN packages k ON k.id=v.package_id WHERE e.id=$1", exec); err != nil {
		return err
	}
	if delay > 0 {
		t := time.Now().Add(delay)
		if x.NotBefore == nil || x.NotBefore.Before(t) {
			x.NotBefore = &t
		}
	}
	dl := time.Now().Add(s.Cfg.Dur("DEPLOY_DEADLINE", 14*24*time.Hour))
	if x.NotBefore != nil {
		dl = x.NotBefore.Add(14 * 24 * time.Hour)
	}
	typ, payload := "software."+x.Action, map[string]any{
		"package_type": x.Type, "name": x.Name, "version": x.Version, "file_name": x.File, "content_hash": x.Hash, "install_args": x.Install, "uninstall_args": x.Uninstall, "detection": x.Detection, "maintenance_window": x.Window, "reboot_policy": x.Reboot, "notify_user": x.Notify}
	if x.Type == "agent" {
		var sig struct{ Signature string }
		if err := json.Unmarshal(x.Detection, &sig); err != nil {
			return err
		}
		typ, payload = "agent.update", map[string]any{"content_hash": x.Hash, "version": x.Version, "signature": sig.Signature}
	}
	tid, err := s.RequestTask(ctx, q, p.TaskRequest{DeviceID: x.Device, Type: typ, SourceRef: exec, NotBefore: x.NotBefore, Deadline: &dl, Payload: payload, Urgent: urgent})
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, "UPDATE task_executions SET task_id=$2, attempts=attempts+1, state='pending' WHERE id=$1", exec, tid)
	return err
}

func (s *svc) onTask(ctx context.Context, q p.Querier, u p.TaskUpdate) error {
	var id, dep string
	var attempts int
	if err := q.QueryRow(ctx, "UPDATE task_executions SET state=$2, exit_code=$3, log=$4, error=$5, started_at=coalesce(started_at,now()), finished_at=CASE WHEN $6 THEN now() END WHERE task_id=$1 RETURNING id,deployment_id,attempts", u.TaskID, u.State, u.ExitCode, u.Log, u.Error, u.Terminal()).Scan(&id, &dep, &attempts); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if !u.Terminal() {
		return nil
	}
	if u.State == "failed" && attempts < s.Cfg.Int("MAX_ATTEMPTS", 3) {
		return s.dispatch(ctx, q, id, s.Cfg.Dur("RETRY_BACKOFF", 30*time.Minute)*time.Duration(attempts), false)
	}
	var total, open, ok int
	if err := q.QueryRow(ctx, "SELECT count(*), count(*) FILTER (WHERE state NOT IN ('done','failed','expired','cancelled')), count(*) FILTER (WHERE state='done') FROM task_executions WHERE deployment_id=$1", dep).Scan(&total, &open, &ok); err != nil {
		return err
	}
	ev := map[string]any{"task_id": dep, "total": total, "succeeded": ok, "success_ratio": float64(ok) / float64(total)}
	if open == 0 {
		t, err := q.Exec(ctx, "UPDATE deployment_tasks SET status='completed', updated_at=now() WHERE id=$1 AND status='running'", dep)
		if err != nil {
			return err
		}
		if t.RowsAffected() > 0 {
			return p.Emit(ctx, q, p.TopicSoftwareCompleted, dep, ev)
		}
	}
	return p.Emit(ctx, q, p.TopicSoftwareUpdated, dep, ev)
}
