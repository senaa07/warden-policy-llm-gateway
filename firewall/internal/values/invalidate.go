package values

import (
	"context"
	"log/slog"

	"github.com/redis/go-redis/v9"
)

// LabelChannel is the Redis pub/sub channel that signals a change to group membership
// (group_members) or to a principal's disabled_at. It follows the registry's pattern (warden:registry):
// whoever changes membership publishes, every firewall drops its derived-label caches.
const LabelChannel = "warden:labels"

// InvalidateLabels drops the cached effective labels. A reader expansion is never cached on its own
// (it is recomputed from group_members on every join), so this is the whole derived-label cache.
func (s *Store) InvalidateLabels() {
	s.mu.Lock()
	s.cache = map[string]Label{}
	s.gen++
	s.mu.Unlock()
}

// PublishLabelChange tells every firewall that group membership or a principal's disabled state
// changed. The branch-2 user admin API must call this after any such write (or run
// `make labels-invalidate`). Nothing in the firewall writes membership.
func PublishLabelChange(ctx context.Context, rdb redis.Cmdable) error {
	return rdb.Publish(ctx, LabelChannel, "changed").Err()
}

// ListenLabelChanges clears the label cache on every LabelChannel message, and on every
// (re)confirmed subscription: a signal published while Redis was unreachable is lost, so after a
// reconnect the cache is dropped too. It runs until ctx ends.
func (s *Store) ListenLabelChanges(ctx context.Context, rdb *redis.Client, log *slog.Logger) {
	sub := rdb.Subscribe(ctx, LabelChannel)
	defer func() { _ = sub.Close() }()
	for {
		select {
		case <-ctx.Done():
			return
		case m, ok := <-sub.ChannelWithSubscriptions():
			if !ok {
				return
			}
			s.onLabelEvent(m, log)
		}
	}
}

// onLabelEvent drops the cache for a published message or a (re)subscription confirmation.
func (s *Store) onLabelEvent(m any, log *slog.Logger) {
	switch e := m.(type) {
	case *redis.Message:
		s.InvalidateLabels()
		log.Info("effective-label cache dropped: membership changed")
	case *redis.Subscription:
		if e.Kind == "subscribe" {
			s.InvalidateLabels()
			log.Info("effective-label cache dropped: label subscription (re)established")
		}
	}
}
