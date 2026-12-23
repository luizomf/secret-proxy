package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luizomf/secret-proxy/internal/store"
)

// Rotation: a refresh token the server replaces on use. Once the server
// has answered, only the new one works (some servers revoke the whole
// login when the old one comes back), so the new value is the login:
//
//   - One request at a time uses a rotating secret (keyedLocks), from
//     reading its value through storing the next one, so two never send
//     the same refresh token.
//   - The new value is written before the client sees the response (or
//     before the access token it renewed is used): atomically, synced
//     to disk where the store is files.
//   - A write that fails keeps the value in memory, used from there, and
//     retried until it lands; the log says so. A value the store changed
//     meanwhile (secret-proxy set) wins over the rotated one.
//
// The one window left: the server rotated, and the proxy died before the
// write landed. That login is lost; sign in again and set the value.

// keyedLocks is one lock per store item, waited on with a context.
type keyedLocks struct {
	mu sync.Mutex
	ch map[string]chan struct{}
}

// lockWait bounds how long a request waits for another's use of a
// rotating secret.
var lockWait = 60 * time.Second

// lock takes every name's lock (in order, so two requests never deadlock)
// and returns the function that releases them.
func (k *keyedLocks) lock(ctx context.Context, names ...string) (func(), error) {
	names = slices.Clone(names)
	slices.Sort(names)
	names = slices.Compact(names)
	ctx, cancel := context.WithTimeout(ctx, lockWait)
	defer cancel()
	var held []chan struct{}
	release := func() {
		for _, c := range held {
			<-c
		}
	}
	for _, n := range names {
		k.mu.Lock()
		if k.ch == nil {
			k.ch = map[string]chan struct{}{}
		}
		c := k.ch[n]
		if c == nil {
			c = make(chan struct{}, 1)
			k.ch[n] = c
		}
		k.mu.Unlock()
		select {
		case c <- struct{}{}:
			held = append(held, c)
		case <-ctx.Done():
			release()
			return nil, fmt.Errorf("%s: busy (another request is renewing it)", n)
		}
	}
	var once sync.Once
	return func() { once.Do(release) }, nil
}

// pendingWrite is a rotated value the store hasn't taken yet. base is
// what the store held when the first unwritten rotation happened: the
// write goes in only over that. tried: a write failed, so the store may
// hold what that write left (keychain's "may have been replaced"), not a
// value someone set.
//
// left: what the store held after a failed write (a write may leave
// something: keychain's delete-then-add), which the next write may
// replace; blind: a write failed and the store couldn't be read after, so
// the next value read counts as left. Anything else in the store is a
// value someone stored (a new sign-in), and it wins.
type pendingWrite struct {
	base, to string
	left     []string
	blind    bool
	force    bool // a created value (issued_by store): written over whatever the store holds
}

// rotations holds the rotated values not stored yet (pending) and, per
// name, the last one stored (done, from base to to): a store that later
// hands back that base (the item copied by migrate-store while the proxy
// rotated it, a backup restored) holds a value the server retired, and
// the proxy uses and stores done.to instead.
type rotations struct {
	mu      sync.Mutex
	pending map[string]pendingWrite
	done    map[string]pendingWrite
	running bool
}

// rotationRetry is how often unwritten rotated values are tried again
// (nanoseconds; atomic, as tests shorten it while retry loops run).
var rotationRetry atomic.Int64

func init() { rotationRetry.Store(int64(15 * time.Second)) } //nolint:gochecknoinits // an atomic.Int64 has no literal form, and tests shorten it while retry loops run

func retryEvery() time.Duration { return time.Duration(rotationRetry.Load()) }

func (w pendingWrite) what() string {
	if w.force {
		return "created value"
	}
	return "rotated value"
}

func (w pendingWrite) lost() string {
	if w.force {
		return "the created key is lost (revoke it at the API and create another)"
	}
	return "this login is lost"
}

func (r *rotations) get(name string) (pendingWrite, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, ok := r.pending[name]
	return w, ok
}

// current is the value of a store item the proxy may rotate: an unwritten
// rotated value first, else the store's (fresh: read past the cache,
// which may still hold the value just replaced).
func (p *Proxy) current(secrets *store.Cache, name string, fresh bool) (string, error) {
	if w, ok := p.rot.get(name); ok {
		return w.to, nil
	}
	if !fresh {
		return secrets.Get(name)
	}
	v, err := secrets.Store.Get(name)
	if err == nil && strings.ContainsAny(v, "\r\n\x00") {
		err = errors.New("value has control characters")
	}
	if err != nil {
		return "", err
	}
	p.rot.mu.Lock()
	d, ok := p.rot.done[name]
	p.rot.mu.Unlock()
	if ok && v == d.base {
		p.log.Warn("the store handed back a rotated-away value (copied or restored since?); using and storing the newer one", "secret", name)
		p.rotated(secrets, name, v, d.to)
		return d.to, nil
	}
	secrets.Put(name, v)
	return v, nil
}

// rotated stores to as name's value in place of from, the value it was
// rotated from. Called with name's lock held. It never fails: a value the
// store doesn't take now is kept in memory and retried.
func (p *Proxy) rotated(secrets *store.Cache, name, from, to string) {
	if from == to {
		return
	}
	w := pendingWrite{base: from}
	p.rot.mu.Lock()
	if prev, ok := p.rot.pending[name]; ok {
		w = prev // still over the store's base, and whatever a failed write left
	}
	w.to = to
	if p.rot.pending == nil {
		p.rot.pending = map[string]pendingWrite{}
	}
	p.rot.pending[name] = w
	p.rot.mu.Unlock()
	if p.persist(secrets, name) {
		p.log.Info("rotated value stored", "secret", name)
		return
	}
	p.retryRotations()
}

// persist writes name's pending value over its base, if the store still
// holds the base. True when nothing is pending for name afterwards.
func (p *Proxy) persist(secrets *store.Cache, name string) bool { //nolint:gocognit // one switch over what the store holds against the pending write; each case is one outcome, under the same lock discipline
	w, ok := p.rot.get(name)
	if !ok {
		return true
	}
	st := secrets.Store
	cur, err := st.Get(name)
	switch {
	case err == nil && cur == w.to:
	case err == nil && cur != w.base && !slices.Contains(w.left, cur) && !w.blind && !w.force:
		// Someone stored a new value (a fresh sign-in) since: it wins.
		p.log.Warn("a rotated value was dropped: the store holds a newer one (set since?)", "secret", name)
		secrets.Put(name, cur)
	case (errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrEmpty)) && !w.force:
		p.log.Warn("a rotated value was dropped: the store no longer holds this secret", "secret", name)
	case err != nil && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrEmpty):
		p.log.Error(w.what()+" not stored yet: can't read the store; kept in memory and retried. If secret-proxy stops first, "+w.lost(), "secret", name, "err", err.Error())
		return false
	default:
		err := st.Set(name, w.to)
		var after string
		var rerr error
		if err != nil {
			after, rerr = st.Get(name)
			if rerr == nil && after == w.to {
				err = nil // it landed all the same
			}
		}
		if err != nil {
			p.log.Error(w.what()+" not stored yet; kept in memory and retried. If secret-proxy stops first, "+w.lost(), "secret", name, "err", err.Error())
			p.rot.mu.Lock()
			if cur, ok := p.rot.pending[name]; ok && cur.to == w.to {
				cur.blind = rerr != nil
				if rerr == nil && after != cur.base && !slices.Contains(cur.left, after) {
					cur.left = append(cur.left, after)
				}
				p.rot.pending[name] = cur
			}
			p.rot.mu.Unlock()
			return false
		}
		secrets.Put(name, w.to)
		if !w.force { // a created key's predecessor still lives: set back to it, it stays
			p.rot.mu.Lock()
			if p.rot.done == nil {
				p.rot.done = map[string]pendingWrite{}
			}
			p.rot.done[name] = pendingWrite{base: w.base, to: w.to}
			p.rot.mu.Unlock()
		}
	}
	p.rot.mu.Lock()
	if cur, ok := p.rot.pending[name]; ok && cur.to == w.to {
		delete(p.rot.pending, name)
	}
	p.rot.mu.Unlock()
	return true
}

// retryRotations starts the loop that writes pending values, unless it
// runs already.
func (p *Proxy) retryRotations() {
	p.rot.mu.Lock()
	defer p.rot.mu.Unlock()
	if p.rot.running {
		return
	}
	p.rot.running = true
	go func() {
		for {
			time.Sleep(retryEvery())
			p.closeMu.Lock()
			closing := p.closing // Close makes the last try itself
			p.closeMu.Unlock()
			if closing || p.flushRotations(context.Background()) {
				return
			}
		}
	}()
}

// flushRotations tries every pending write once, each under its lock
// (waited for until ctx ends). True when none is left (the retry loop
// then ends).
func (p *Proxy) flushRotations(ctx context.Context) bool {
	p.rot.mu.Lock()
	names := make([]string, 0, len(p.rot.pending))
	for n := range p.rot.pending {
		names = append(names, n)
	}
	p.rot.mu.Unlock()
	_, secrets := p.snapshot() // the store the config uses now
	for _, n := range names {
		unlock, err := p.locks.lock(ctx, n)
		if err != nil {
			continue
		}
		if p.persist(secrets, n) {
			p.log.Info("rotated value stored", "secret", n)
		}
		unlock()
	}
	p.rot.mu.Lock()
	defer p.rot.mu.Unlock()
	if len(p.rot.pending) == 0 {
		p.rot.running = false
		return true
	}
	return false
}

// unsaved names the rotated values the store hasn't taken (for Close).
func (p *Proxy) unsaved() []string {
	p.rot.mu.Lock()
	defer p.rot.mu.Unlock()
	var out []string
	for n := range p.rot.pending {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}
