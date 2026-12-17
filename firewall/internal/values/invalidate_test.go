package values

import (
	"log/slog"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
)

func newBare() *Store { return &Store{cache: map[string]Label{}} }

// The effective-label cache is dropped by a signal, a resubscribe or its max age, and a read that raced an invalidation is not cached.
func TestLabelCacheInvalidation(t *testing.T) {
	t.Run("fill after invalidate is not cached", func(t *testing.T) {
		s := newBare()
		s.mu.Lock()
		gen := s.gen // an Effective read starts here
		s.mu.Unlock()
		s.InvalidateLabels() // the membership signal lands before the read writes back
		s.fill("v_1", Label{Readers: []string{"stale"}}, gen)
		if _, ok := s.cache["v_1"]; ok {
			t.Fatal("stale label cached after invalidation")
		}
		s.mu.Lock()
		gen = s.gen
		s.mu.Unlock()
		s.fill("v_2", Label{}, gen)
		if _, ok := s.cache["v_2"]; !ok {
			t.Fatal("fresh read should be cached")
		}
	})

	t.Run("resubscribe, message and max age clear the cache", func(t *testing.T) {
		log := slog.New(slog.DiscardHandler)
		for name, ev := range map[string]any{
			"subscribe": &redis.Subscription{Kind: "subscribe", Channel: LabelChannel},
			"message":   &redis.Message{Channel: LabelChannel},
		} {
			s := newBare()
			s.cache["v"] = Label{}
			s.onLabelEvent(ev, log)
			if len(s.cache) != 0 {
				t.Fatalf("%s: cache not cleared", name)
			}
		}
		s := newBare()
		s.cache["v"] = Label{}
		s.onLabelEvent(&redis.Subscription{Kind: "unsubscribe"}, log)
		if len(s.cache) != 1 {
			t.Fatal("unsubscribe must not clear")
		}
		// a lost signal heals itself: past the max age the cache is dropped without any message
		s.since = time.Now().Add(-labelCacheMaxAge - time.Second)
		s.expireCache()
		if len(s.cache) != 0 {
			t.Fatal("cache older than the max age must be dropped")
		}
		s.cache["w"] = Label{}
		s.since = time.Now()
		s.expireCache()
		if len(s.cache) != 1 {
			t.Fatal("a young cache must stay")
		}
	})
}

