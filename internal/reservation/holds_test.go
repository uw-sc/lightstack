package reservation

import (
	"slices"
	"sync"
	"testing"
	"time"
)

// The zero value is ready to use: a service embeds Holds as a field and never constructs it.
func TestHoldsZeroValue(t *testing.T) {
	var h Holds
	if h.Held("id") {
		t.Fatal("an id nothing ever held reads as held")
	}
	release := h.Hold("id")
	if !h.Held("id") {
		t.Fatal("a held id reads as not held")
	}
	if h.Held("other") {
		t.Fatal("holding one id holds another")
	}
	release()
	if h.Held("id") {
		t.Fatal("the id is still held after its only hold was released")
	}
}

// A hold is counted, so a second request's failed claim of an id another request is writing does
// not release the first's hold.
func TestHoldsAreCounted(t *testing.T) {
	var h Holds
	first := h.Hold("id")
	second := h.Hold("id")
	second()
	if !h.Held("id") {
		t.Fatal("releasing one of two holds released the id")
	}
	first()
	if h.Held("id") {
		t.Fatal("the id is still held after both holds were released")
	}
}

// A release runs once: calling it again releases nothing, neither another request's hold nor one
// taken later.
func TestHoldsReleaseTwiceIsANoOp(t *testing.T) {
	t.Run("a later hold", func(t *testing.T) {
		var h Holds
		release := h.Hold("id")
		release()
		release()
		later := h.Hold("id")
		if !h.Held("id") {
			t.Fatal("a hold taken after a double release reads as not held")
		}
		later()
		if h.Held("id") {
			t.Fatal("the id is still held after the later hold was released")
		}
	})
	t.Run("another request's hold", func(t *testing.T) {
		var h Holds
		mine := h.Hold("id")
		theirs := h.Hold("id")
		mine()
		mine()
		if !h.Held("id") {
			t.Fatal("releasing one hold twice released another request's hold")
		}
		theirs()
		if h.Held("id") {
			t.Fatal("the id is still held after every hold was released")
		}
	})
}

// Holds is shared by every request of a process; run with -race.
func TestHoldsConcurrent(t *testing.T) {
	var h Holds
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			release := h.Hold("id")
			_ = h.Held("id")
			release()
		})
	}
	wg.Wait()
	if h.Held("id") {
		t.Fatal("the id is still held after every concurrent hold was released")
	}
}

// No request can hold an id, and so claim it, between WithUnheld's check that none holds it and fn.
// Otherwise a sweep's reset, compare-and-set on the status and this process, would match a retry's
// live claim: a newer write of the same row by the same process.
func TestHoldsNoHoldDuringWithUnheld(t *testing.T) {
	var h Holds
	release := h.Hold("held")
	defer release()
	var got []string
	h.WithUnheld([]string{"held", "left"}, func(unheld []string) {
		got = unheld
		holding := make(chan struct{})
		go func() {
			defer h.Hold("left")()
			close(holding)
		}()
		select {
		case <-holding:
			t.Error("a request held the id while fn was running")
		case <-time.After(100 * time.Millisecond):
		}
	})
	if !slices.Equal(got, []string{"left"}) {
		t.Errorf("fn got %v; want only the unheld [left]", got)
	}
}
