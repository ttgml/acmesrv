package acme

import (
	"sync"
	"time"
)

// RateLimitConfig 速率限制配置
type RateLimitConfig struct {
	// RequestsPerSecond 每秒请求数（令牌桶补充速率）
	RequestsPerSecond float64 `json:"requests_per_second"`
	// BurstSize 突发请求数（令牌桶容量）
	BurstSize int `json:"burst_size"`
	// Enabled 是否启用速率限制
	Enabled bool `json:"enabled"`
}

// maxRateLimitBuckets 限制内存中跟踪的标识符数量上限
const maxRateLimitBuckets = 10000

// DefaultRateLimitConfig 默认速率限制配置
func DefaultRateLimitConfig() *RateLimitConfig {
	return &RateLimitConfig{
		RequestsPerSecond: 10.0, // 默认每秒 10 个请求
		BurstSize:         20,   // 默认突发 20 个请求
		Enabled:           true,
	}
}

// RateLimiter 速率限制器（每个标识符独立令牌桶）
type RateLimiter struct {
	config  *RateLimitConfig
	mu      sync.Mutex
	buckets map[string]*tokenBucket // 按 IP 或账户 ID 跟踪
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

// NewRateLimiter 创建新的速率限制器
func NewRateLimiter(config *RateLimitConfig) *RateLimiter {
	return &RateLimiter{
		config:  config,
		buckets: make(map[string]*tokenBucket),
	}
}

// take 对单个标识符执行令牌桶算法，返回是否允许以及需要等待的秒数。
// 调用方必须持有 rl.mu。
func (rl *RateLimiter) take(identifier string) (bool, int) {
	b := rl.buckets[identifier]
	if b == nil {
		b = &tokenBucket{tokens: float64(rl.config.BurstSize), lastRefill: time.Now()}
		rl.buckets[identifier] = b
	}

	now := time.Now()
	elapsed := now.Sub(b.lastRefill).Seconds()
	b.tokens += elapsed * rl.config.RequestsPerSecond
	if b.tokens > float64(rl.config.BurstSize) {
		b.tokens = float64(rl.config.BurstSize)
	}
	b.lastRefill = now

	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}

	retryAfter := int((1.0 - b.tokens) / rl.config.RequestsPerSecond)
	if retryAfter < 1 {
		retryAfter = 1
	}
	return false, retryAfter
}

// evictIfNeeded 限制内存占用。调用方必须持有 rl.mu。
func (rl *RateLimiter) evictIfNeeded() {
	if len(rl.buckets) <= maxRateLimitBuckets {
		return
	}
	now := time.Now()
	for id, b := range rl.buckets {
		// 已完全回满的桶视为空闲客户端，可直接丢弃。
		if now.Sub(b.lastRefill).Seconds()*rl.config.RequestsPerSecond >= float64(rl.config.BurstSize) {
			delete(rl.buckets, id)
		}
	}
	// 仍然过多则整体重置，避免内存无限增长。
	if len(rl.buckets) > maxRateLimitBuckets {
		rl.buckets = make(map[string]*tokenBucket)
	}
}

// Allow 检查是否允许请求
func (rl *RateLimiter) Allow(identifier string) bool {
	if !rl.config.Enabled {
		return true
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.evictIfNeeded()
	allowed, _ := rl.take(identifier)
	return allowed
}

// AllowWithLimit 检查是否允许请求，并返回限制信息
func (rl *RateLimiter) AllowWithLimit(identifier string) (allowed bool, retryAfter int) {
	if !rl.config.Enabled {
		return true, 0
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.evictIfNeeded()
	return rl.take(identifier)
}

// GetConfig 获取当前配置
func (rl *RateLimiter) GetConfig() *RateLimitConfig {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return rl.config
}

// UpdateConfig 更新配置
func (rl *RateLimiter) UpdateConfig(config *RateLimitConfig) {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.config = config
}

// Reset 重置速率限制器
func (rl *RateLimiter) Reset() {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	rl.buckets = make(map[string]*tokenBucket)
}
