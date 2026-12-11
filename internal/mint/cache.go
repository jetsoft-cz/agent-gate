package mint

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"time"
)

const (
	// DefaultMargin: a cached token is replaced when less than this remains.
	DefaultMargin = 2 * time.Minute
	// DefaultMintTimeout bounds one mint run by the cache.
	DefaultMintTimeout = 30 * time.Second
)

// CacheOptions configures a Cache. Zero values select the defaults.
type CacheOptions struct {
	// Margin before expiry at which a token is re-minted (DefaultMargin).
	// For a token whose whole lifetime is shorter than 2×Margin, half of its
	// lifetime is used instead.
	Margin time.Duration
	// MintTimeout bounds one mint (DefaultMintTimeout).
	MintTimeout time.Duration
	// Now is the clock (time.Now).
	Now func() time.Time
}

// Cache holds minted tokens in memory, at most one per Minter.Key().
//
// Get mints when no usable token is cached; concurrent callers for the same
// key share one mint (and its error – failures are not cached). Wipe zeroes
// every cached token and discards mints in flight, so a mint completing after
// Wipe never repopulates the cache. Close ends the mints in flight and waits
// for them (process shutdown).
type Cache struct {
	margin      time.Duration
	mintTimeout time.Duration
	now         func() time.Time

	base     context.Context // canceled by Close; ends every mint in flight
	stopBase context.CancelFunc
	runs     sync.WaitGroup // mint goroutines

	mu      sync.Mutex
	gen     uint64 // bumped by Wipe; a flight from an older generation is discarded
	closed  bool
	entries map[string]*cacheEntry
	flights map[string]*flight
	waiting int // callers waiting for a flight (observed by tests)
}

// Result is what GetAt returns.
type Result struct {
	// Value is a copy of the token owned by the caller, who must Wipe it.
	Value []byte
	// Expires is when the token expires.
	Expires time.Time
	// Minted is true for exactly one caller per newly minted token: the
	// first one that received it from its mint (the mint's initiator, unless
	// it stopped waiting). Callers served from the cache get false. Use it
	// to record a mint once per token, not once per call.
	Minted bool
}

type cacheEntry struct {
	value     []byte // owned by the cache
	expires   time.Time
	refreshAt time.Time
}

type flight struct {
	done     chan struct{}
	gen      uint64
	canceled bool  // WipeKey during the flight
	err      error // set before done is closed
	claimed  bool  // a caller has been told Minted for this flight's token
}

// NewCache returns an empty cache.
func NewCache(opts CacheOptions) *Cache {
	if opts.Margin <= 0 {
		opts.Margin = DefaultMargin
	}
	if opts.MintTimeout <= 0 {
		opts.MintTimeout = DefaultMintTimeout
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	base, stop := context.WithCancel(context.Background())
	return &Cache{
		margin:      opts.Margin,
		mintTimeout: opts.MintTimeout,
		now:         opts.Now,
		base:        base,
		stopBase:    stop,
		entries:     map[string]*cacheEntry{},
		flights:     map[string]*flight{},
	}
}

// Get returns a token for m, minting it with secret when no usable token is
// cached. The returned slice is a copy owned by the caller, who must Wipe it.
// secret is copied if a mint starts, so the caller may wipe it as soon as Get
// returns. If ctx ends while waiting, Get returns ctx.Err(); the mint itself
// continues (bounded by MintTimeout, ended by Close) and its result is cached.
func (c *Cache) Get(ctx context.Context, m Minter, secret []byte) ([]byte, error) {
	r, err := c.GetAt(ctx, c.Generation(), m, secret)
	return r.Value, err
}

// Generation returns the current wipe generation. A caller that reads its
// secret from a store which wipes the cache together with its secrets takes
// the generation BEFORE reading the secret and passes it to GetAt: a wipe in
// between then makes GetAt fail with ErrWiped instead of minting with a
// secret that has been wiped elsewhere.
func (c *Cache) Generation() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// GetAt is Get for a caller that obtained gen (Generation) before reading
// secret: if the cache has been wiped since, nothing is served or minted and
// ErrWiped is returned. It also reports the token's expiry and whether this
// caller is the one that received a newly minted token (Result.Minted).
func (c *Cache) GetAt(ctx context.Context, gen uint64, m Minter, secret []byte) (Result, error) {
	if m == nil {
		return Result{}, errors.New("mint: nil minter")
	}
	key := m.Key()
	c.mu.Lock()
	if c.closed || gen != c.gen {
		c.mu.Unlock()
		return Result{}, ErrWiped
	}
	if r, ok := c.usableLocked(key, true); ok {
		c.mu.Unlock()
		return r, nil
	}
	f := c.flights[key]
	if f == nil {
		f = &flight{done: make(chan struct{}), gen: c.gen}
		c.flights[key] = f
		c.runs.Add(1)
		go c.run(context.WithoutCancel(ctx), key, m, bytes.Clone(secret), f)
	}
	c.waiting++
	c.mu.Unlock()

	var ctxErr error
	select {
	case <-f.done:
	case <-ctx.Done():
		ctxErr = ctx.Err()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waiting--
	if ctxErr != nil {
		return Result{}, ctxErr
	}
	if f.err != nil {
		return Result{}, f.err
	}
	// The flight stored its token; serve the current entry (it may already
	// be a newer one). Gone means wiped in the meantime.
	r, ok := c.usableLocked(key, false)
	if !ok {
		return Result{}, ErrWiped
	}
	if !f.claimed {
		f.claimed, r.Minted = true, true
	}
	return r, nil
}

// usableLocked returns a copy of the cached token for key if it has not
// expired and, with fresh, is not inside the refresh margin.
func (c *Cache) usableLocked(key string, fresh bool) (Result, bool) {
	e := c.entries[key]
	if e == nil {
		return Result{}, false
	}
	now := c.now()
	if !now.Before(e.expires) || (fresh && !now.Before(e.refreshAt)) {
		return Result{}, false
	}
	return Result{Value: bytes.Clone(e.value), Expires: e.expires}, true
}

// Values returns copies of the unexpired tokens cached for the given keys
// (for masking them in output). The caller must Wipe them.
func (c *Cache) Values(keys ...string) [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out [][]byte
	for _, k := range keys {
		if r, ok := c.usableLocked(k, false); ok {
			out = append(out, r.Value)
		}
	}
	return out
}

// Close wipes the cache, ends every mint in flight (their callers get
// ErrWiped or their context error) and waits until the mint goroutines have
// returned. Afterwards every Get fails with ErrWiped. Call it on shutdown.
func (c *Cache) Close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.stopBase()
	c.Wipe()
	c.runs.Wait()
}

func (c *Cache) run(ctx context.Context, key string, m Minter, secret []byte, f *flight) {
	defer c.runs.Done()
	ctx, cancel := context.WithTimeout(ctx, c.mintTimeout)
	stop := context.AfterFunc(c.base, cancel)
	tok, err := m.Mint(ctx, secret)
	stop()
	cancel()
	Wipe(secret)

	c.mu.Lock()
	defer close(f.done)
	defer c.mu.Unlock()
	if c.flights[key] == f {
		delete(c.flights, key)
	}
	now := c.now()
	switch {
	case f.canceled || f.gen != c.gen:
		Wipe(tok.Value)
		f.err = ErrWiped
	case err != nil:
		Wipe(tok.Value)
		f.err = err
	case len(tok.Value) == 0 || !now.Before(tok.Expires):
		Wipe(tok.Value)
		f.err = newErr(ErrBadResponse, "", "minted token is empty or already expired")
	default:
		exp := tok.Expires
		if exp.Sub(now) > MaxLifetime {
			exp = now.Add(MaxLifetime)
		}
		margin := min(c.margin, exp.Sub(now)/2)
		if old := c.entries[key]; old != nil {
			Wipe(old.value)
		}
		c.entries[key] = &cacheEntry{value: tok.Value, expires: exp, refreshAt: exp.Add(-margin)}
	}
}

// Wipe zeroes and drops every cached token and discards all mints in flight
// (their callers get ErrWiped). Call it whenever the vault wipes its secrets.
func (c *Cache) Wipe() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for k, e := range c.entries {
		Wipe(e.value)
		delete(c.entries, k)
	}
	clear(c.flights)
}

// WipeKey zeroes and drops the token cached for key and discards a mint in
// flight for it (e.g. after a target rejected the token, or on rotation of
// that secret).
func (c *Cache) WipeKey(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.entries[key]; e != nil {
		Wipe(e.value)
		delete(c.entries, key)
	}
	if f := c.flights[key]; f != nil {
		f.canceled = true
		delete(c.flights, key)
	}
}
