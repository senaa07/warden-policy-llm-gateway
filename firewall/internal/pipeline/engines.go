package pipeline

import (
	"bytes"
	"container/list"
	"context"
	"fmt"
	"sync"

	"github.com/senaa07/warden/firewall/internal/policy"
)

// BundleLoader rebuilds a bundle by content hash (policy.Activator).
type BundleLoader interface {
	LoadBySHA(ctx context.Context, sha []byte) (*policy.Bundle, error)
}

// maxEngines bounds the number of compiled bundles kept for runs pinned to older bundles.
const maxEngines = 16

// engineCache returns the engine of the bundle a run is pinned to: the live one when its hash
// matches, otherwise a bounded LRU of engines loaded on demand. A load error is an error: the
// caller denies (a run is never evaluated under a different bundle).
type engineCache struct {
	mu    sync.Mutex
	order *list.List // front = most recent; values are *engineEntry
	byKey map[string]*list.Element
	// sf makes concurrent misses for one sha share a single load.
	loading map[string]*loadCall
}

type engineEntry struct {
	key string
	eng *policy.Engine
}

type loadCall struct {
	done chan struct{}
	eng  *policy.Engine
	err  error
}

func newEngineCache() *engineCache {
	return &engineCache{order: list.New(), byKey: map[string]*list.Element{}, loading: map[string]*loadCall{}}
}

func (p *Pipeline) engineFor(ctx context.Context, sha []byte) (*policy.Engine, error) {
	if cur := p.Policy.Current(); cur != nil && bytes.Equal(cur.Bundle().SHA256, sha) {
		return cur, nil
	}
	if p.Bundles == nil {
		return nil, fmt.Errorf("run pinned to bundle %x, which is not the active one and no loader is configured", sha)
	}
	p.engOnce.Do(func() { p.engines = newEngineCache() })
	return p.engines.get(ctx, sha, p.Bundles)
}

func (c *engineCache) get(ctx context.Context, sha []byte, l BundleLoader) (*policy.Engine, error) {
	key := string(sha)
	c.mu.Lock()
	if el, ok := c.byKey[key]; ok {
		c.order.MoveToFront(el)
		eng := el.Value.(*engineEntry).eng
		c.mu.Unlock()
		return eng, nil
	}
	if lc, ok := c.loading[key]; ok {
		c.mu.Unlock()
		select {
		case <-lc.done:
			return lc.eng, lc.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	lc := &loadCall{done: make(chan struct{})}
	c.loading[key] = lc
	c.mu.Unlock()

	b, err := l.LoadBySHA(context.WithoutCancel(ctx), sha)
	c.mu.Lock()
	delete(c.loading, key)
	if err == nil {
		lc.eng = policy.NewEngine(b)
		c.byKey[key] = c.order.PushFront(&engineEntry{key: key, eng: lc.eng})
		for c.order.Len() > maxEngines {
			last := c.order.Back()
			c.order.Remove(last)
			delete(c.byKey, last.Value.(*engineEntry).key)
		}
	}
	lc.err = err
	c.mu.Unlock()
	close(lc.done)
	return lc.eng, lc.err
}
