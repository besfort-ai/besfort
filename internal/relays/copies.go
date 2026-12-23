package relays

import (
	"context"
	"time"
)

const (
	lookEvery = 3 * time.Second  // how often a copy of the app looks for a newer one
	aliveFor  = 15 * time.Second // without news for this long, a copy is gone
	goodbye   = 2 * time.Second
)

// Ready says that this copy of the app takes requests now. While an update runs, there is an older
// copy as well. It sees this one, ends its relay connections and takes no new ones, so the relays
// come here. A copy that never gets ready takes nothing away.
func (h *Hub) Ready() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.done.Err() == nil {
		h.running.Add(1)
		go h.giveWay()
	}
}

// giveWay looks for a newer copy until the server stops.
func (h *Hub) giveWay() {
	defer h.running.Done()
	var number int64
	failed := false
	tick := time.NewTicker(h.look)
	defer tick.Stop()
	for h.done.Err() == nil {
		ctx, cancel := context.WithTimeout(h.done, dbLimit)
		own, replaced, err := h.store.SayReady(ctx, number, aliveFor)
		cancel()
		if err == nil {
			number = own
			h.setReplaced(replaced)
		} else if !failed && h.done.Err() == nil { // once, not every few seconds
			h.log.Warn("cannot look for a newer copy of the app", "err", err)
		}
		failed = err != nil
		select {
		case <-tick.C:
		case <-h.done.Done():
		}
	}
	// Without the goodbye an older copy waits for aliveFor. That is no reason to stop slowly.
	ctx, cancel := context.WithTimeout(context.Background(), goodbye)
	defer cancel()
	if err := h.store.SayGone(ctx, number); err != nil {
		h.log.Warn("the end of this copy of the app could not be written down", "err", err)
	}
}

func (h *Hub) isReplaced() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.replaced
}

func (h *Hub) setReplaced(replaced bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.replaced == replaced {
		return
	}
	h.replaced = replaced
	if !replaced {
		h.log.Info("the newer copy of the app is gone, so this one takes relays again")
		return
	}
	h.log.Info("a newer copy of the app is ready, so the relays move there", "relays", len(h.open))
	for _, o := range h.open {
		go o.Close()
	}
}
