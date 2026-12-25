package reservation

import (
	"slices"
	"sync"
)

// Holds records the rows a request of this process is writing, from before its claim until the
// request returns, whether its undo succeeded or not. A claim of this process that no request holds is
// one whose undo failed, and the service's sweep completes it; a claim a request holds is never
// touched, and a sweep that must not race a new claim of the same id checks and completes it under
// the lock (WithUnheld). Holds are counted, so a request whose claim fails does not release another's hold on the
// same row. The zero value is ready to use.
type Holds struct {
	mu sync.Mutex
	n  map[string]int
}

// Hold records id as being written and returns the release, which the request defers. The release
// runs once; calling it again releases nothing.
func (h *Holds) Hold(id string) (release func()) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.n == nil {
		h.n = map[string]int{}
	}
	h.n[id]++
	return sync.OnceFunc(func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if h.n[id]--; h.n[id] == 0 {
			delete(h.n, id)
		}
	})
}

// Held reports whether a request of this process is writing id.
func (h *Holds) Held(id string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n[id] > 0
}

// WithUnheld runs fn with those of ids no request holds, and keeps every Hold and release waiting
// until fn returns. A request holds its row before it claims it, so none can claim a row between this
// check and fn: a compare-and-set in fn on the claim's status and this process then matches only a
// claim whose request has ended, never a newer write of the same row. fn is not called when every id
// is held.
func (h *Holds) WithUnheld(ids []string, fn func(unheld []string)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if unheld := slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return h.n[id] > 0 }); len(unheld) > 0 {
		fn(unheld)
	}
}
