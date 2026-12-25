package platform

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type ctxKey int

const corrKey ctxKey = 1

// CorrelationID, isteğe/olaya bağlı izleme kimliğini döndürür.
func CorrelationID(ctx context.Context) string {
	s, _ := ctx.Value(corrKey).(string)
	return s
}

func WithCorrelation(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, corrKey, id)
}

var corrRe = regexp.MustCompile(`^[A-Za-z0-9._-]{8,64}$`)

func NewID() string { return uuid.Must(uuid.NewV7()).String() }

func IsUUID(s string) bool { _, err := uuid.Parse(s); return err == nil && len(s) == 36 }

// AuditRec, bir yönetici işleminin denetim kaydıdır.
type AuditRec struct {
	TargetType string `json:"target_type"`
	TargetID   string `json:"target_id"`
	Details    any    `json:"details,omitempty"`
}

// Ctx, tek bir API isteğinin çalışma bağlamıdır. Yazma isteklerinde veritabanı
// transaction'ı ilk kullanımda açılır; iş verisi, olaylar ve denetim kaydı birlikte commit edilir.
type Ctx struct {
	context.Context
	App   *App
	W     http.ResponseWriter
	R     *http.Request
	P     *Principal
	Perm  string
	Audit AuditRec

	write  bool
	tx     pgx.Tx
	status int
	raw    bool
	after  []func()
}

// Raw, yanıtın işleyici tarafından doğrudan yazıldığını bildirir.
func (c *Ctx) Raw() http.ResponseWriter { c.raw = true; return c.W }
func (c *Ctx) Status(code int)          { c.status = code }

// After, yalnızca başarılı commit sonrasında çalışacak işi ekler.
func (c *Ctx) After(f func()) { c.after = append(c.after, f) }

func (c *Ctx) DB() Querier {
	if !c.write {
		return c.App.DB
	}
	if c.tx == nil {
		tx, err := c.App.DB.Begin(c)
		if err != nil {
			return failedQuerier{err}
		}
		c.tx = tx
	}
	return c.tx
}

func (c *Ctx) Exec(sql string, args ...any) (int64, error) {
	t, err := c.DB().Exec(c, sql, args...)
	return t.RowsAffected(), err
}
func (c *Ctx) One(sql string, args ...any) (json.RawMessage, error) {
	return One(c, c.DB(), sql, args...)
}
func (c *Ctx) Many(sql string, args ...any) ([]json.RawMessage, error) {
	return Many(c, c.DB(), sql, args...)
}
func (c *Ctx) Into(dst any, sql string, args ...any) error { return Into(c, c.DB(), dst, sql, args...) }
func (c *Ctx) Emit(topic, key string, data any) error      { return Emit(c, c.DB(), topic, key, data) }

func (c *Ctx) Q(k string) string { return strings.TrimSpace(c.R.URL.Query().Get(k)) }

// ID, yol parametresini UUID olarak doğrular.
func (c *Ctx) ID(name string) (string, error) {
	v := c.R.PathValue(name)
	if !IsUUID(v) {
		return "", NotFound("Kayıt")
	}
	return v, nil
}

// Body, JSON gövdeyi katı biçimde çözer (bilinmeyen alan reddedilir).
func (c *Ctx) Body(dst any) error {
	d := json.NewDecoder(c.R.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return err
		}
		return BadRequest("JSON gövdesi okunamadı: " + strings.TrimPrefix(err.Error(), "json: "))
	}
	if d.More() {
		return BadRequest("Gövdede birden fazla JSON değeri var")
	}
	return nil
}

func (c *Ctx) Target(typ, id string, details any) { c.Audit = AuditRec{typ, id, details} }

// RequireScope, isteğin yetkisinin verilen site/grupları kapsamasını şart koşar.
func (c *Ctx) RequireScope(siteID string, groups []string) error {
	if c.P.Allows(c.Perm, siteID, groups) {
		return nil
	}
	return Forbidden("Bu kaynak yetki kapsamınızın dışında")
}

// RequireGlobal, kapsamı olmayan (kurum geneli) kaynaklar için global yetki ister.
func (c *Ctx) RequireGlobal() error {
	if all, _, _ := c.P.Scopes(c.Perm); all {
		return nil
	}
	return Forbidden("Bu işlem global kapsam gerektirir")
}

// ---- Listeleme ----

type Query struct {
	c    *Ctx
	sql  strings.Builder
	args []any
}

// Query, cursor sayfalamalı liste sorgusu kurar. Temel sorgu bir WHERE içermeli ve id sütunu döndürmelidir.
func (c *Ctx) Query(base string, args ...any) *Query {
	q := &Query{c: c, args: args}
	q.sql.WriteString(base)
	return q
}

func (q *Query) Arg(v any) string { q.args = append(q.args, v); return "$" + strconv.Itoa(len(q.args)) }

func (q *Query) And(cond string) *Query { q.sql.WriteString(" AND " + cond); return q }

// Eq, query parametresi doluysa eşitlik filtresi ekler.
func (q *Query) Eq(param, col string) *Query {
	if v := q.c.Q(param); v != "" {
		q.And(col + "::text = " + q.Arg(v))
	}
	return q
}

func (q *Query) Search(param string, cols ...string) *Query {
	v := q.c.Q(param)
	if v == "" {
		return q
	}
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(v)
	a := q.Arg("%" + esc + "%")
	parts := make([]string, len(cols))
	for i, col := range cols {
		parts[i] = col + "::text ILIKE " + a
	}
	return q.And("(" + strings.Join(parts, " OR ") + ")")
}

// Scope, kullanıcının kapsamı dışındaki satırları gizler. groupCol boş olabilir.
func (q *Query) Scope(siteCol, groupCol string) *Query {
	all, sites, groups := q.c.P.Scopes(q.c.Perm)
	if all {
		return q
	}
	cond := siteCol + " = ANY(" + q.Arg(sites) + "::uuid[])"
	if groupCol != "" {
		cond += " OR " + groupCol + " && " + q.Arg(groups) + "::uuid[]"
	}
	return q.And("(" + cond + ")")
}

type Page struct {
	Data       []json.RawMessage `json:"data"`
	NextCursor *string           `json:"next_cursor"`
	Total      *int64            `json:"total,omitempty"`
}

func (q *Query) Page() (any, error) {
	limit := 50
	if n, err := strconv.Atoi(q.c.Q("limit")); err == nil && n > 0 {
		limit = min(n, 500)
	}
	base := q.sql.String()
	p := &Page{}
	if q.c.Q("total") == "true" {
		var n int64
		if err := q.c.DB().QueryRow(q.c, "SELECT count(*) FROM ("+base+") q", q.args...).Scan(&n); err != nil {
			return nil, err
		}
		p.Total = &n
	}
	where := ""
	if cur := q.c.Q("cursor"); cur != "" {
		if !IsUUID(cur) {
			return nil, Invalid("cursor", "geçersiz")
		}
		where = " WHERE q.id < " + q.Arg(cur)
	}
	rows, err := Many(q.c, q.c.DB(), "SELECT * FROM ("+base+") q"+where+" ORDER BY q.id DESC LIMIT "+strconv.Itoa(limit+1), q.args...)
	if err != nil {
		return nil, err
	}
	if len(rows) > limit {
		rows = rows[:limit]
		var last struct{ ID string }
		if err := json.Unmarshal(rows[limit-1], &last); err != nil {
			return nil, err
		}
		p.NextCursor = &last.ID
	}
	p.Data = rows
	return p, nil
}

// ---- Rotalar ----

type Handler func(c *Ctx) (any, error)

const maxBody = 2 << 20

// Read, yetki kontrollü okuma ucu ekler. perm boşsa yalnızca oturum gerekir.
func (a *App) Read(pattern, perm string, h Handler) {
	a.handle(pattern, func(c *Ctx) error {
		if err := a.authorize(c, perm); err != nil {
			return err
		}
		return c.respond(h(c))
	})
}

// Write, denetimli yazma ucu ekler. Denetim kaydı iş verisiyle aynı transaction'da
// outbox'a yazılır; yazılamazsa işlemin tamamı geri alınır (fail-closed).
func (a *App) Write(pattern, perm, action string, h Handler) {
	a.handle(pattern, func(c *Ctx) error {
		if err := a.authorize(c, perm); err != nil {
			a.auditDenied(c, action, err)
			return err
		}
		c.write = true
		err := a.runWrite(c, pattern, action, h)
		if err != nil {
			a.auditDenied(c, action, err)
		}
		return err
	})
}

func (a *App) runWrite(c *Ctx, pattern, action string, h Handler) error {
	defer func() {
		if c.tx != nil {
			_ = c.tx.Rollback(context.WithoutCancel(c))
		}
	}()
	idem := c.R.Header.Get("Idempotency-Key")
	if idem != "" {
		if len(idem) > 200 {
			return Invalid("Idempotency-Key", "en fazla 200 karakter")
		}
		done, err := a.replay(c, idem, pattern)
		if done || err != nil {
			return err
		}
	}
	v, err := h(c)
	if err != nil {
		return err
	}
	if c.status == 0 {
		c.status = 200
	}
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := a.auditEvent(c, c.DB(), action, "success", ""); err != nil {
		return fmt.Errorf("denetim kaydı yazılamadı: %w", err)
	}
	if idem != "" {
		if _, err := c.Exec("UPDATE idempotency_keys SET status=$1, body=$2::jsonb WHERE actor=$3 AND key=$4 AND route=$5",
			c.status, string(body), c.P.ID, idem, pattern); err != nil {
			return err
		}
	}
	if err := c.tx.Commit(c); err != nil {
		return err
	}
	c.tx = nil
	a.Kick()
	for _, f := range c.after {
		f()
	}
	if c.raw {
		return nil
	}
	return writeJSON(c.W, c.status, json.RawMessage(body))
}

func (a *App) replay(c *Ctx, key, route string) (bool, error) {
	h := sha256.New()
	h.Write([]byte(c.R.URL.RequestURI() + "\n"))
	if !strings.HasPrefix(c.R.Header.Get("Content-Type"), "multipart/") {
		b, err := io.ReadAll(c.R.Body)
		if err != nil {
			return false, err
		}
		h.Write(b)
		c.R.Body = io.NopCloser(bytes.NewReader(b))
	}
	sum := hex.EncodeToString(h.Sum(nil))
	n, err := c.Exec("INSERT INTO idempotency_keys(actor,key,route,request_hash) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", c.P.ID, key, route, sum)
	if err != nil || n == 1 {
		return false, err
	}
	var prev string
	var status *int
	var body []byte
	if err := c.DB().QueryRow(c, "SELECT request_hash,status,body FROM idempotency_keys WHERE actor=$1 AND key=$2 AND route=$3", c.P.ID, key, route).Scan(&prev, &status, &body); err != nil {
		return false, err
	}
	if prev != sum || status == nil {
		return false, NewProblem(422, "idempotency", "Idempotency-Key uyuşmazlığı", "Bu anahtar farklı bir istekle kullanılmış")
	}
	c.W.Header().Set("Idempotent-Replay", "true")
	return true, writeJSON(c.W, *status, json.RawMessage(body))
}

// Internal, yalnızca servis token'ı ile çağrılabilen uç ekler; transaction'lıdır, yönetici denetimi yazmaz.
func (a *App) Internal(pattern string, h Handler) {
	a.handle(pattern, func(c *Ctx) error {
		from, err := VerifyServiceToken(a.serviceKey, a.Name, Bearer(c.R))
		if err != nil {
			return err
		}
		c.P = &Principal{ID: "svc:" + from, Service: from}
		return c.transact(h)
	})
}

// Public, kimlik doğrulamasız uç ekler (giriş, OIDC dönüşü gibi); transaction'lıdır.
func (a *App) Public(pattern string, h Handler) {
	a.handle(pattern, func(c *Ctx) error { return c.transact(h) })
}

func (c *Ctx) transact(h Handler) error {
	c.write = c.App.DB != nil
	defer func() {
		if c.tx != nil {
			_ = c.tx.Rollback(context.WithoutCancel(c))
		}
	}()
	v, err := h(c)
	if err != nil {
		return err
	}
	if c.tx != nil {
		if err := c.tx.Commit(c); err != nil {
			return err
		}
		c.tx = nil
		c.App.Kick()
	}
	for _, f := range c.after {
		f()
	}
	return c.respond(v, nil)
}

func (c *Ctx) respond(v any, err error) error {
	if err != nil {
		return err
	}
	if c.raw {
		return nil
	}
	if c.status == 0 {
		c.status = 200
	}
	return writeJSON(c.W, c.status, v)
}

func writeJSON(w http.ResponseWriter, status int, v any) error {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
	return nil
}

func (a *App) authorize(c *Ctx, perm string) error {
	tok := Bearer(c.R)
	if tok == "" {
		return Unauthorized("Bearer token gerekli")
	}
	p, _, err := a.Auth.Verify(c, tok)
	if err != nil {
		return err
	}
	c.P, c.Perm = p, perm
	if perm != "" && !p.Can(perm) {
		return Forbidden("Gerekli yetki: " + perm)
	}
	return nil
}

func (a *App) auditEvent(c *Ctx, q Querier, action, outcome, reason string) error {
	d := map[string]any{
		"actor_id": c.P.ID, "actor_email": c.P.Email, "action": action, "outcome": outcome,
		"target_type": c.Audit.TargetType, "target_id": c.Audit.TargetID, "details": c.Audit.Details,
		"ip": ClientIP(c.R), "service": a.Name, "reason": reason,
	}
	return Emit(c, q, TopicAudit, c.P.ID, d)
}

// auditDenied, yetki reddini ayrı bir kayıtla denetime yazar.
func (a *App) auditDenied(c *Ctx, action string, err error) {
	var p *Problem
	if c.P == nil || a.DB == nil || !errors.As(err, &p) || p.Status != 403 {
		return
	}
	if e := a.auditEvent(c, a.DB, action, "denied", p.Detail); e != nil {
		a.Log.ErrorContext(c, "ret denetim kaydı yazılamadı", "err", e)
	}
	a.Kick()
}

// ClientIP, güvenilen gateway'in eklediği başlığı, yoksa soket adresini kullanır.
func ClientIP(r *http.Request) string {
	if ip := net.ParseIP(r.Header.Get("X-Real-IP")); ip != nil {
		return ip.String()
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) {
	if s.code == 0 {
		s.code = c
	}
	s.ResponseWriter.WriteHeader(c)
}
func (s *statusWriter) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = 200
	}
	return s.ResponseWriter.Write(b)
}
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }
func (s *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if s.code == 0 {
		s.code = 101
	}
	return http.NewResponseController(s.ResponseWriter).Hijack()
}

func (a *App) handle(pattern string, f func(c *Ctx) error) {
	a.Mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		c := &Ctx{Context: r.Context(), App: a, W: w, R: r}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		if err := f(c); err != nil {
			a.Fail(w, r, err)
		}
	})
}

// Fail, hatayı Problem Details olarak yazar; iç hatalar yalnızca loglanır.
func (a *App) Fail(w http.ResponseWriter, r *http.Request, err error) {
	p, internal := AsProblem(err)
	p.CorrelationID = CorrelationID(r.Context())
	if internal && r.Context().Err() == nil {
		a.Log.ErrorContext(r.Context(), "istek başarısız", "path", r.URL.Path, "err", err)
	}
	if strings.HasPrefix(r.Header.Get("Accept-Language"), "en") {
		p.translate()
	}
	WriteProblem(w, p)
}

// Middleware: correlation ID, panik yakalama, log ve metrik.
func (a *App) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Correlation-ID")
		if !corrRe.MatchString(id) {
			id = NewID()
		}
		ctx := WithCorrelation(r.Context(), id)
		r = r.WithContext(ctx)
		w.Header().Set("X-Correlation-ID", id)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		sw := &statusWriter{ResponseWriter: w}
		start := time.Now()
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				a.Log.ErrorContext(ctx, "panic", "value", fmt.Sprint(v), "stack", string(debug.Stack()))
				if sw.code == 0 {
					p, _ := AsProblem(errors.New("panic"))
					p.CorrelationID = id
					WriteProblem(sw, p)
				}
			}
			if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" || r.URL.Path == "/metrics" {
				return
			}
			route := r.Pattern
			if route == "" {
				route = "unmatched"
			}
			d := time.Since(start)
			a.Metrics.Add("http_requests_total", 1, "route", route, "code", strconv.Itoa(sw.code))
			a.Metrics.Observe("http_request_duration_seconds", d.Seconds(), "route", route)
			lvl := slog.LevelInfo
			if sw.code >= 500 {
				lvl = slog.LevelError
			}
			a.Log.Log(ctx, lvl, "http", "method", r.Method, "path", r.URL.Path, "status", sw.code, "ms", d.Milliseconds(), "ip", ClientIP(r))
		}()
		next.ServeHTTP(sw, r)
	})
}
