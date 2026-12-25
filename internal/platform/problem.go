package platform

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const problemBase = "https://api.kurum.local/problems/"

// FieldError tek bir alanın doğrulama hatasıdır.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

// Problem, RFC 7807 hata gövdesidir ve error arayüzünü uygular.
type Problem struct {
	Type          string       `json:"type"`
	Title         string       `json:"title"`
	Status        int          `json:"status"`
	Detail        string       `json:"detail,omitempty"`
	CorrelationID string       `json:"correlation_id,omitempty"`
	Errors        []FieldError `json:"errors,omitempty"`
}

func (p *Problem) Error() string { return p.Title + ": " + p.Detail }

func NewProblem(status int, kind, title, detail string) *Problem {
	return &Problem{Type: problemBase + kind, Title: title, Status: status, Detail: detail}
}

func Invalid(field, msg string) *Problem {
	p := NewProblem(422, "validation", "Doğrulama hatası", field+": "+msg)
	p.Errors = []FieldError{{field, msg}}
	return p
}
func BadRequest(d string) *Problem { return NewProblem(400, "bad-request", "Geçersiz istek", d) }
func Unauthorized(d string) *Problem {
	return NewProblem(401, "unauthorized", "Kimlik doğrulanamadı", d)
}
func Forbidden(d string) *Problem { return NewProblem(403, "forbidden", "Yetki yok", d) }
func NotFound(what string) *Problem {
	return NewProblem(404, "not-found", "Bulunamadı", what+" bulunamadı")
}
func Conflict(d string) *Problem { return NewProblem(409, "conflict", "Çakışma", d) }
func TooMany() *Problem {
	return NewProblem(429, "rate-limit", "Çok fazla istek", "İstek sınırı aşıldı, daha sonra deneyin")
}
func Unavailable(d string) *Problem { return NewProblem(503, "unavailable", "Servis hazır değil", d) }

// AsProblem herhangi bir hatayı güvenli bir yanıta çevirir; iç ayrıntı dışarı sızmaz.
func AsProblem(err error) (p *Problem, internal bool) {
	if errors.As(err, &p) {
		cp := *p
		return &cp, false
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return NotFound("Kayıt"), false
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return Conflict("Aynı kayıt zaten var"), false
		case "23503":
			return NewProblem(422, "validation", "Doğrulama hatası", "İlişkili kayıt bulunamadı"), false
		case "23514", "23502", "22P02", "22007", "22008", "22001", "22003":
			return NewProblem(422, "validation", "Doğrulama hatası", "Alan değeri geçersiz"), false
		}
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return NewProblem(413, "too-large", "İstek çok büyük", "Gövde boyutu sınırı aşıldı"), false
	}
	return NewProblem(500, "internal", "Beklenmeyen hata", "İşlem tamamlanamadı"), true
}

func WriteProblem(w http.ResponseWriter, p *Problem) {
	w.Header().Set("Content-Type", "application/problem+json")
	if p.Status == 429 && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "60")
	}
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}
