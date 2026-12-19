package health

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeDB struct{ ping, schema error }

func (f fakeDB) Ping(context.Context) error     { return f.ping }
func (f fakeDB) SchemaOK(context.Context) error { return f.schema }

type fakeRedis struct{ err error }

func (f fakeRedis) Ping(context.Context) error { return f.err }

func readyz(db fakeDB, r fakeRedis) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	Checker{DB: db, Redis: r}.Readyz(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	return rec
}

// Readiness fails closed on a missing schema, Redis, pins or policy; healthz is liveness only.
func TestHealth(t *testing.T) {
	t.Run("readyz", func(t *testing.T) {
		tests := []struct {
			name   string
			db     fakeDB
			redis  fakeRedis
			status int
			code   string
		}{
			{"ok", fakeDB{}, fakeRedis{}, 200, `"status":"ok"`},
			{"db down", fakeDB{ping: errors.New("x")}, fakeRedis{}, 503, "DB_UNAVAILABLE"},
			{"redis down", fakeDB{}, fakeRedis{err: errors.New("x")}, 503, "REDIS_UNAVAILABLE"},
			{"schema missing", fakeDB{schema: errors.New("relation does not exist")}, fakeRedis{}, 503, "SCHEMA_MISSING"},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				rec := readyz(tt.db, tt.redis)
				if rec.Code != tt.status || !strings.Contains(rec.Body.String(), tt.code) {
					t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
				}
			})
		}
	})

	t.Run("schema missing", func(t *testing.T) {
		rec := readyz(fakeDB{schema: errors.New("no table")}, fakeRedis{})
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "SCHEMA_MISSING") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
		}
	})

	t.Run("healthz", func(t *testing.T) {
		rec := httptest.NewRecorder()
		Healthz(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
		}
	})

	t.Run("nil redis client", func(t *testing.T) {
		rec := httptest.NewRecorder()
		c := Checker{DB: fakeDB{}, Redis: redisClient{nil}}
		c.Readyz(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "REDIS_UNAVAILABLE") {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body)
		}
	})

	t.Run("pins not loaded", func(t *testing.T) {
		for ready, want := range map[bool]int{false: http.StatusServiceUnavailable, true: http.StatusOK} {
			rec := httptest.NewRecorder()
			Checker{DB: fakeDB{}, Redis: fakeRedis{}, Pins: fakePins(ready)}.Readyz(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if rec.Code != want || (!ready && !strings.Contains(rec.Body.String(), "REGISTRY_NOT_LOADED")) {
				t.Fatalf("ready=%v status=%d body=%s", ready, rec.Code, rec.Body)
			}
		}
	})

	t.Run("policy not loaded", func(t *testing.T) {
		for ready, want := range map[bool]int{false: http.StatusServiceUnavailable, true: http.StatusOK} {
			rec := httptest.NewRecorder()
			Checker{DB: fakeDB{}, Redis: fakeRedis{}, Policy: fakePins(ready)}.Readyz(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if rec.Code != want || (!ready && !strings.Contains(rec.Body.String(), "POLICY_NOT_LOADED")) {
				t.Fatalf("ready=%v status=%d body=%s", ready, rec.Code, rec.Body)
			}
		}
	})
}

type fakePins bool

func (f fakePins) Ready() bool { return bool(f) }
