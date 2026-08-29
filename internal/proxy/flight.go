package proxy

import "sync"

// flightGroup collapses concurrent calls sharing a key into one execution.
// Late arrivals wait on the in flight call and receive its result.
type flightGroup struct {
	mu    sync.Mutex
	calls map[string]*flight
}

type flight struct {
	wg   sync.WaitGroup
	body []byte
	err  error
}

// Do runs fn unless a call with the same key is already running, in which case
// it waits for that one.
func (g *flightGroup) Do(key string, fn func() ([]byte, error)) ([]byte, error) {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = map[string]*flight{}
	}
	if c, running := g.calls[key]; running {
		g.mu.Unlock()
		c.wg.Wait()
		return c.body, c.err
	}
	c := &flight{}
	c.wg.Add(1)
	g.calls[key] = c
	g.mu.Unlock()

	c.body, c.err = fn()
	c.wg.Done()

	g.mu.Lock()
	delete(g.calls, key)
	g.mu.Unlock()
	return c.body, c.err
}
