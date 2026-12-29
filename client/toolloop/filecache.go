package toolloop

import (
	"container/list"
	"crypto/sha256"
	"sync"
	"time"
)

// entryOverhead is what an entry is counted as on top of its text: the key,
// the list element and the map slot, roughly.
const entryOverhead = 128

// fileCache keeps the text of parsed PDFs, and what is read of their scanned
// pages, by a SHA-256 key (cacheKey, cacheKeyOf): each
// entry for ttl from when it was stored, at most max bytes in all, the least
// recently used going first.
type fileCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int64
	size    int64
	order   *list.List // of *cacheEntry, most recently used first
	entries map[[sha256.Size]byte]*list.Element
	now     func() time.Time
	// expiry drops the entries whose time is up; nil when none is kept.
	expiry *time.Timer
	// pending are the keys being parsed now.
	pending map[[sha256.Size]byte]*flight
	// storing, when set, is called as a parsed text is stored (tests).
	storing func()
}

// flight is a parse in progress. done closes when it ends; then err is how it
// failed, or nil and text is the text, which the waiters take from here: the
// cache may not have kept it (too large, or already evicted).
type flight struct {
	done chan struct{}
	err  error
	text string
}

type cacheEntry struct {
	key     [sha256.Size]byte
	text    string
	expires time.Time
}

func newFileCache(ttl time.Duration, max int64, now func() time.Time) *fileCache {
	return &fileCache{ttl: ttl, max: max, order: list.New(), entries: map[[sha256.Size]byte]*list.Element{},
		pending: map[[sha256.Size]byte]*flight{}, now: now}
}

// claim returns the text kept for key (ok). Otherwise, when another caller
// is parsing it, the flight to wait for; and when none is, the caller is now
// the one, and must call done exactly once, with the text or the error.
func (c *fileCache) claim(key [sha256.Size]byte) (text string, ok bool, wait *flight, done func(text string, err error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if text, ok := c.getLocked(key); ok {
		return text, true, nil, nil
	}
	if f, busy := c.pending[key]; busy {
		return "", false, f, nil
	}
	f := &flight{done: make(chan struct{})}
	c.pending[key] = f
	return "", false, nil, func(text string, err error) {
		// Stored before the key leaves pending: a request that comes in
		// between then finds the text, rather than parsing the file again.
		// The waiters take it from the flight.
		if err == nil {
			c.put(key, text)
		}
		c.mu.Lock()
		delete(c.pending, key)
		c.mu.Unlock()
		f.err, f.text = err, text
		close(f.done)
	}
}

func (c *fileCache) get(key [sha256.Size]byte) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.getLocked(key)
}

func (c *fileCache) getLocked(key [sha256.Size]byte) (string, bool) {
	el, ok := c.entries[key]
	if !ok {
		return "", false
	}
	e := el.Value.(*cacheEntry)
	if !c.now().Before(e.expires) {
		c.remove(el)
		return "", false
	}
	c.order.MoveToFront(el)
	return e.text, true
}

func (c *fileCache) put(key [sha256.Size]byte, text string) {
	if c.storing != nil {
		c.storing()
	}
	cost := int64(len(text)) + entryOverhead
	if cost > c.max {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		c.remove(el)
	}
	c.entries[key] = c.order.PushFront(&cacheEntry{key: key, text: text, expires: c.now().Add(c.ttl)})
	c.size += cost
	for c.size > c.max {
		c.remove(c.order.Back())
	}
	if c.expiry == nil {
		c.expiry = time.AfterFunc(c.ttl, c.sweep)
	}
}

// replace changes the text kept for key, if one is, until when it was kept
// already.
func (c *fileCache) replace(key [sha256.Size]byte, text string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old, ok := c.getLocked(key)
	if !ok {
		return
	}
	c.entries[key].Value.(*cacheEntry).text = text
	c.size += int64(len(text)) - int64(len(old))
	for c.size > c.max {
		c.remove(c.order.Back())
	}
}

func (c *fileCache) remove(el *list.Element) {
	e := c.order.Remove(el).(*cacheEntry)
	delete(c.entries, e.key)
	c.size -= int64(len(e.text)) + entryOverhead
}

// sweep drops the expired entries, and comes back when the next one's time is
// up: a text no request asks for again does not stay in memory past its time,
// on an idle gateway either.
func (c *fileCache) sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	next := time.Duration(-1)
	for el := c.order.Back(); el != nil; {
		prev := el.Prev()
		if left := el.Value.(*cacheEntry).expires.Sub(now); left <= 0 {
			c.remove(el)
		} else if next < 0 || left < next {
			next = left
		}
		el = prev
	}
	if c.expiry = nil; next >= 0 {
		c.expiry = time.AfterFunc(next, c.sweep)
	}
}
