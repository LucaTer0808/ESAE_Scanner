package limiter

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/LucaTer0808/ESAE_Scanner/model"
	"golang.org/x/time/rate"
)

var (
	errNotEnabled    = errors.New("rate limiting is not enabled")
	errNotRegistered = errors.New("ip address is not registered with the rate limiter")
)

type ipRateLimiter struct {
	mu      sync.Mutex
	global  *rate.Limiter
	ipLimit rate.Limit
	perIP   map[string]*workerAwareLimiter
}

// workerAwareLimiter lets the application count how many workers are currently working on one IP address. If
// the worker count is 0 and the token bucket is filled up, a cleanup worker routine can throw the map entry out.
type workerAwareLimiter struct {
	limiter *rate.Limiter
	workers uint64
}

var instance *ipRateLimiter

// EnableRateLimiting sets up the global and the per-IP rate limits from cfg. Only the first call has an effect.
func EnableRateLimiting(cfg model.Configuration) {
	if instance != nil {
		log.Printf("Rate limiter already enabled")
		return
	}

	instance = &ipRateLimiter{
		global:  rate.NewLimiter(rate.Limit(cfg.GlobalRateLimit), 1),
		ipLimit: rate.Limit(cfg.IPRateLimit),
		perIP:   make(map[string]*workerAwareLimiter),
	}
}

// Register marks one worker as working on host. Call it before scanning the host.
func Register(host model.Host) {
	if instance == nil {
		log.Printf("Rate limiter not enabled, registering IP %v is not possible", host.IPv4)
		return
	}

	instance.register(host)
}

// Unregister marks one worker as finished with host. Call it after scanning the host.
func Unregister(host model.Host) {
	if instance == nil {
		log.Printf("Rate limiter not enabled, unregistering IP %v is not possible", host.IPv4)
		return
	}

	instance.unregister(host)
}

// Wait blocks until the per-IP and the global limiter both allow one request to ip. The host must be registered.
func Wait(ctx context.Context, ip string) {
	if instance == nil {
		log.Printf("Rate limiter not enabled. Waiting is not possible")
		return
	}

	instance.wait(ctx, ip)
}

// wait blocks on the IP's limiter and then on the global limiter. It logs and returns if the IP is not registered.
func (l *ipRateLimiter) wait(ctx context.Context, ip string) {
	l.mu.Lock()
	entry, ok := l.perIP[ip]
	l.mu.Unlock()
	if !ok {
		log.Printf("No worker registered for that IP address. Waiting is not possible")
		return
	}

	if err := entry.limiter.Wait(ctx); err != nil {
		log.Printf("Could not wait for IP address %s to become available: %v", ip, err)
		return
	}
	err := l.global.Wait(ctx)
	if err != nil {
		log.Printf("Could not wait for the global rate limiter to become available: %v", err)
	}
}

// register increments the worker count for host's IP, creating its limiter on first use.
func (l *ipRateLimiter) register(host model.Host) {
	l.mu.Lock()
	defer l.mu.Unlock()

	if entry, ok := l.perIP[host.IPv4]; ok {
		entry.workers++
		return
	}
	l.perIP[host.IPv4] = &workerAwareLimiter{
		limiter: rate.NewLimiter(l.ipLimit, 1),
		workers: 1,
	}
}

// unregister decrements the worker count for host's IP. It logs if no worker is registered for it.
func (l *ipRateLimiter) unregister(host model.Host) {
	l.mu.Lock()
	defer l.mu.Unlock()

	entry, ok := l.perIP[host.IPv4]
	if !ok || entry.workers == 0 {
		log.Printf("Could not unregister IP address %s: no worker is registered for it", host.IPv4)
		return
	}
	entry.workers--
}

// Cleanup removes idle IP entries every interval. Run it in its own goroutine. It returns once done is closed.
func Cleanup(done <-chan struct{}, interval time.Duration) {
	if instance == nil {
		log.Printf("cleanup not started: %v", errNotEnabled)
		return
	}

	for {
		select {
		case <-done:
			return
		case <-time.After(interval):
			instance.evictIdle()
		}
	}
}

// evictIdle removes entries without registered workers whose token bucket is full. A new limiter also starts
// with a full bucket, so removing such an entry does not change the rate limit for its IP.
func (l *ipRateLimiter) evictIdle() {
	l.mu.Lock()
	defer l.mu.Unlock()

	for ip, entry := range l.perIP {
		if entry.workers == 0 && entry.limiter.Tokens() >= float64(entry.limiter.Burst()) {
			delete(l.perIP, ip)
		}
	}
}
