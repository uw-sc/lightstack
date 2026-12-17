package glance

import "sync"

// writeHolds records the images a request of this process is writing, from before its claim until
// the request returns, whether its undo succeeded or not. A claim of this process that no request
// holds is one an undo failed to return to queued, and the sweep returns it (SweepInterruptedWrites);
// a claim a request holds is never touched. Holds are counted, so a request whose claim fails does
// not release another's hold on the same image.
type writeHolds struct {
	mu sync.Mutex
	n  map[string]int
}

// hold records imageID as being written and returns the release, which the request defers.
func (w *writeHolds) hold(imageID string) (release func()) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.n == nil {
		w.n = map[string]int{}
	}
	w.n[imageID]++
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.n[imageID]--; w.n[imageID] == 0 {
			delete(w.n, imageID)
		}
	}
}

// holds reports whether a request of this process is writing imageID.
func (w *writeHolds) holds(imageID string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.n[imageID] > 0
}
