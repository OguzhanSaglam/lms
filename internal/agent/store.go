package agent

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver" // cgo gerektirmeyen SQLite
)

// store, agent'ın kalıcı yerel deposudur: görev kuyruğu, gönderilmeyi bekleyen raporlar, politika önbelleği.
type store struct{ db *sql.DB }

func openStore(path string) (*store, error) {
	db, err := sql.Open("sqlite3", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(wal)&_pragma=synchronous(full)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	_, err = db.Exec(`
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS tasks (id TEXT PRIMARY KEY, type TEXT NOT NULL, payload BLOB NOT NULL, not_before INTEGER NOT NULL DEFAULT 0, deadline INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL DEFAULT 'queued', retry_count INTEGER NOT NULL DEFAULT 0, next_at INTEGER NOT NULL DEFAULT 0, scratch BLOB, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS outbox (seq INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT NOT NULL, body BLOB NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS policies (id TEXT PRIMARY KEY, version INTEGER NOT NULL, name TEXT NOT NULL, type TEXT NOT NULL, definition BLOB NOT NULL, state TEXT NOT NULL DEFAULT '', error TEXT NOT NULL DEFAULT '', reported TEXT NOT NULL DEFAULT '');`)
	return &store{db}, err
}

func (s *store) get(k string, v any) bool {
	var b []byte
	if s.db.QueryRow("SELECT v FROM kv WHERE k=?", k).Scan(&b) != nil {
		return false
	}
	return json.Unmarshal(b, v) == nil
}

func (s *store) set(k string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.Exec("INSERT INTO kv VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", k, b)
	return err
}

// enqueue, raporu kalıcı kuyruğa yazar; ağ yokken birikir, bağlantı gelince sırayla gider.
func (s *store) enqueue(path string, body any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if _, err = s.db.Exec("INSERT INTO outbox(path,body,created_at) VALUES(?,?,?)", path, b, time.Now().Unix()); err != nil {
		return err
	}
	// Uzun süre çevrimdışı kalan cihazda telemetri diski doldurmasın; görev raporları asla silinmez.
	_, err = s.db.Exec("DELETE FROM outbox WHERE path='/telemetry' AND seq NOT IN (SELECT seq FROM outbox WHERE path='/telemetry' ORDER BY seq DESC LIMIT 2000)")
	return err
}

type report struct {
	seq      int64
	path     string
	body     []byte
	attempts int
}

func (s *store) nextReport() (*report, error) {
	var r report
	err := s.db.QueryRow("SELECT seq,path,body,attempts FROM outbox ORDER BY seq LIMIT 1").Scan(&r.seq, &r.path, &r.body, &r.attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &r, err
}

func (s *store) dropReport(seq int64) error {
	_, err := s.db.Exec("DELETE FROM outbox WHERE seq=?", seq)
	return err
}

type task struct {
	ID        string
	Type      string
	Payload   []byte
	NotBefore int64
	Deadline  int64
	State     string
	Retry     int
	Scratch   []byte
}

func (s *store) addTask(t task) error {
	_, err := s.db.Exec("INSERT INTO tasks(id,type,payload,not_before,deadline,created_at) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING", t.ID, t.Type, t.Payload, t.NotBefore, t.Deadline, time.Now().Unix())
	return err
}

// dueTasks, çalıştırılabilir görevleri geliş sırasıyla verir.
func (s *store) openTasks(now int64) ([]task, error) {
	rows, err := s.db.Query("SELECT id,type,payload,not_before,deadline,state,retry_count,scratch FROM tasks WHERE state NOT IN ('done','failed') AND not_before<=? AND next_at<=? ORDER BY created_at,id", now, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []task
	for rows.Next() {
		var t task
		if err := rows.Scan(&t.ID, &t.Type, &t.Payload, &t.NotBefore, &t.Deadline, &t.State, &t.Retry, &t.Scratch); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// setTask, durumu ve sunucuya gidecek raporu aynı transaction'da yazar: ikisi birbirinden kopamaz.
func (s *store) setTask(id, state string, rep map[string]any) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("UPDATE tasks SET state=? WHERE id=?", state, id); err != nil {
		return err
	}
	if rep != nil {
		b, err := json.Marshal(rep)
		if err != nil {
			return err
		}
		if _, err := tx.Exec("INSERT INTO outbox(path,body,created_at) VALUES(?,?,?)", "/tasks/"+id+"/status", b, time.Now().Unix()); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *store) retryTask(id string, at int64) error {
	_, err := s.db.Exec("UPDATE tasks SET state='queued', retry_count=retry_count+1, next_at=? WHERE id=?", at, id)
	return err
}

func (s *store) scratch(id string, b []byte) error {
	_, err := s.db.Exec("UPDATE tasks SET scratch=? WHERE id=?", b, id)
	return err
}

func (s *store) prune() error {
	_, err := s.db.Exec("DELETE FROM tasks WHERE state IN ('done','failed') AND created_at<?", time.Now().Add(-30*24*time.Hour).Unix())
	return err
}

// Policy, uygulanmış ya da uygulanacak politika kaydıdır.
type Policy struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Type       string          `json:"type"`
	Version    int             `json:"version"`
	Definition json.RawMessage `json:"definition"`
	State      string          `json:"-"`
	Error      string          `json:"-"`
	Reported   string          `json:"-"`
}

func (s *store) policies() ([]Policy, error) {
	rows, err := s.db.Query("SELECT id,version,name,type,definition,state,error,reported FROM policies ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Policy
	for rows.Next() {
		var x Policy
		var d []byte
		if err := rows.Scan(&x.ID, &x.Version, &x.Name, &x.Type, &d, &x.State, &x.Error, &x.Reported); err != nil {
			return nil, err
		}
		x.Definition = d
		out = append(out, x)
	}
	return out, rows.Err()
}

func (s *store) savePolicies(ps []Policy) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	keep := map[string]bool{}
	for _, x := range ps {
		keep[x.ID] = true
		if _, err := tx.Exec("INSERT INTO policies(id,version,name,type,definition) VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version, name=excluded.name, type=excluded.type, definition=excluded.definition", x.ID, x.Version, x.Name, x.Type, []byte(x.Definition)); err != nil {
			return err
		}
	}
	rows, err := tx.Query("SELECT id FROM policies")
	if err != nil {
		return err
	}
	var gone []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		if !keep[id] {
			gone = append(gone, id)
		}
	}
	rows.Close()
	for _, id := range gone {
		if _, err := tx.Exec("DELETE FROM policies WHERE id=?", id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *store) policyResult(id, state, msg string) error {
	_, err := s.db.Exec("UPDATE policies SET state=?, error=? WHERE id=?", state, msg, id)
	return err
}

func (s *store) policyReported(id, mark string) error {
	_, err := s.db.Exec("UPDATE policies SET reported=? WHERE id=?", mark, id)
	return err
}
