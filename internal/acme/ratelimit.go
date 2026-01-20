package acme

import (
	"sync"
	"time"
)

// RateLimitConfig 速率限制配置
type RateLimitConfig struct {
	// RequestsPerSecond 每秒请求数（令牌桶容量）
	RequestsPerSecond float64 `json:"requests_per_second"`
	// BurstSize 突发请求数（令牌桶大小）
	BurstSize int `json:"burst_size"`
	// Enabled 是否启用速率限制
	Enabled bool `json:"enabled"`
}

// DefaultRateLimitConfig 默认速率限制配置
func DefaultRateLimitConfig() *RateLimitConfig {
	return &RateLimitConfig{
		RequestsPerSecond: 10.0, // 默认每秒 10 个请求
		BurstSize:         20,   // 默认突发 20 个请求
		Enabled:           true,
	}
}

// RateLimiter 速率限制器（使用令牌桶算法）
type RateLimiter struct {
	config        *RateLimitConfig
	tokens        float64
	lastRefill    time.Time
	mu            sync.Mutex
	requestCounts map[string]*requestInfo // 按 IP 或账户 ID 跟踪请求
}

type requestInfo struct {
	count     int
	resetTime time.Time
}

// NewRateLimiter 创建新的速率限制器
func NewRateLimiter(config *RateLimitConfig) *RateLimiter {
	return &RateLimiter{
		config:        config,
		tokens:        float64(config.BurstSize),
		lastRefill:    time.Now(),
		requestCounts: make(map[string]*requestInfo),
	}
}

// Allow 检查是否允许请求
func (rl *RateLimiter) Allow(identifier string) bool {
	if !rl.config.Enabled {
		return true
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	// 令牌桶算法：补充令牌
	now := time.Now()
	elapsed := now.Sub(rl.lastRefill).Seconds()
	rl.tokens = rl.tokens + elapsed*rl.config.RequestsPerSecond
	if rl.tokens > float64(rl.config.BurstSize) {
		rl.tokens = float64(rl.config.BurstSize)
	}
	rl.lastRefill = now

	// 检查是否有足够令牌
	if rl.tokens >= 1 {
		rl.tokens--
		return true
	}

	return false
}

// AllowWithLimit 检查是否允许请求，并返回限制信息
func (rl *RateLimiter) AllowWithLimit(identifier string) (allowed bool, retryAfter int) {
	if !rl.config.Enabled {
		return true, 0
	}

	rl.mu.Lock()
	defer rl.mu.Unlock()

	// 令牌桶算法：补充令牌
	now := time.Now()
	elapsed := now.Sub(rl.lastRefill).Seconds()
	rl.tokens = rl.tokens + elapsed*rl.config.RequestsPerSecond
	if rl.tokens > float64(rl.config.BurstSize) {
		rl.tokens = float64(rl.config.BurstSize)
	}
	rl.lastRefill = now

	// 检查是否有足够令牌
	if rl.tokens >= 1 {
		rl.tokens--
		return true, 0
	}

	// 计算需要等待的时间（秒）
	retryAfter = int((1.0 - rl.tokens) / rl.config.RequestsPerSecond)
	if retryAfter < 1 {
		retryAfter = 1
	}

	return false, retryAfter
}

// GetConfig 获取当前配置
func (rl *RateLimiter) GetConfig() *RateLimitConfig {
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
	rl.tokens = float64(rl.config.BurstSize)
	rl.lastRefill = time.Now()
	rl.requestCounts = make(map[string]*requestInfo)
}
