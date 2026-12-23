package run

import "sync"

// changes counts the changes and wakes who waits for the next one. It never waits for them, so it can be used with locks held.
type changes struct {
	mu   sync.Mutex
	n    uint64
	next chan struct{}
}

func (c *changes) notify() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
	if c.next != nil {
		close(c.next)
		c.next = nil
	}
}

func (c *changes) last() (n uint64, next <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.next == nil {
		c.next = make(chan struct{})
	}
	return c.n, c.next
}

// Changes returns how many changes there were in the open report, or in which one is open, and a channel that is closed at
// the next. To miss none, call it before reading what may change.
func (rs *Reports) Changes() (n uint64, next <-chan struct{}) { return rs.changes.last() }
