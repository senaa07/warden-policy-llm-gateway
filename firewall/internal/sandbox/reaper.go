package sandbox

import (
	"context"
	"time"
)

const (
	// DefaultIdle is how long a sandbox may sit unused before the reaper destroys it.
	DefaultIdle = 15 * time.Minute
	// ReapInterval is the longest reaper period; a shorter idle limit shortens it.
	ReapInterval = 60 * time.Second
)

func (m *Manager) idle() time.Duration {
	if m.IdleAfter > 0 {
		return m.IdleAfter
	}
	return DefaultIdle
}

// Reap destroys sandboxes idle longer than the idle limit (DefaultIdle unless IdleAfter is set).
func (m *Manager) Reap(ctx context.Context) error {
	rows, err := m.Store.Idle(ctx, m.idle())
	if err != nil {
		return err
	}
	var first error
	for _, r := range rows {
		reaped, err := m.reapOne(ctx, r)
		if err != nil {
			m.log().Error("reap sandbox", "sandbox", r.ID, "err", err)
			if first == nil {
				first = err
			}
			continue
		}
		if reaped {
			m.log().Info("sandbox reaped (idle)", "sandbox", r.ID, "run", r.RunID, "server", r.Server)
		}
	}
	return first
}

// reapOne destroys r if it is still idle once it holds the (run, server) lock. The candidate list
// is a moment old: a use since then (Create reuse, TouchRun) must keep the sandbox.
func (m *Manager) reapOne(ctx context.Context, r Row) (bool, error) {
	l := m.lockFor(r.RunID + "\x00" + r.Server)
	l.Lock()
	defer l.Unlock()
	idle, err := m.Store.IsIdle(ctx, r.ID, m.idle())
	if err != nil || !idle {
		return false, err
	}
	return true, m.destroy(ctx, r, "")
}

// RunReaper reaps every ReapInterval (or twice per idle limit, if that is shorter) until ctx ends.
func (m *Manager) RunReaper(ctx context.Context) {
	t := time.NewTicker(max(time.Second, min(ReapInterval, m.idle()/2)))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := m.Reap(ctx); err != nil {
				m.log().Warn("reaper pass failed", "err", err)
			}
		}
	}
}

// ReapOrphans runs at start: it closes open rows whose container is gone (killed_reason policy),
// removes every managed container that has no open row, and removes managed networks that no
// surviving sandbox uses. Sandboxes with an open row and a live container are kept.
func (m *Manager) ReapOrphans(ctx context.Context) error {
	managed := map[string]string{labelManaged: "1"}
	containers, err := m.Docker.ListContainers(ctx, managed)
	if err != nil {
		return err
	}
	rows, err := m.Store.OpenAll(ctx)
	if err != nil {
		return err
	}
	live := map[string]bool{}
	for _, c := range containers {
		live[c.ID] = true
	}
	keptNet := map[string]bool{}
	keptCtr := map[string]bool{}
	for _, r := range rows {
		if live[r.ContainerID] {
			keptCtr[r.ContainerID] = true
			keptNet[r.Network] = true
			continue
		}
		if err := m.Docker.RemoveNetwork(ctx, r.Network); err != nil {
			return err
		}
		if err := m.Store.Close(ctx, r.ID, "policy"); err != nil {
			return err
		}
		m.log().Warn("sandbox row closed: container gone", "sandbox", r.ID)
	}
	for _, c := range containers {
		if keptCtr[c.ID] {
			continue
		}
		if err := m.Docker.RemoveContainer(ctx, c.ID); err != nil {
			return err
		}
		m.log().Warn("orphan container removed", "container", c.ID, "name", c.Name)
	}
	// Per-call code sandboxes do not outlive the manager: their rows and volumes go too.
	if err := m.Store.CloseOpenExecs(ctx); err != nil {
		return err
	}
	vols, err := m.Docker.ListVolumes(ctx, managed)
	if err != nil {
		return err
	}
	for _, v := range vols {
		if err := m.Docker.RemoveVolume(ctx, v); err != nil {
			return err
		}
		m.log().Warn("orphan volume removed", "volume", v)
	}
	nets, err := m.Docker.ListNetworks(ctx, managed)
	if err != nil {
		return err
	}
	for _, n := range nets {
		if keptNet[n.Name] {
			continue
		}
		if err := m.Docker.RemoveNetwork(ctx, n.Name); err != nil {
			return err
		}
		m.log().Warn("orphan network removed", "network", n.Name)
	}
	return nil
}
