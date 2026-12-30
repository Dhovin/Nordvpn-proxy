package logs

import (
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Entry represents a single structured log line in the portal ring buffer.
type Entry struct {
	ID        uint64    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	Source    string    `json:"source"`
	Level     string    `json:"level"`
	Message   string    `json:"message"`
}

var (
	tokenFlagRe   = regexp.MustCompile(`(?i)(--token[=\s]+)\S+`)
	apiKeyRe      = regexp.MustCompile(`nvpn_[0-9a-fA-F]{16,}`)
	querySecretRe = regexp.MustCompile(`(?i)([?&](?:apikey|api_key|token|access_token|password|passwd|secret|auth)=)[^&\s]+`)
)

// RingBuffer stores the most recent log lines with secret scrubbing and SSE broadcast.
type RingBuffer struct {
	mu      sync.RWMutex
	entries []Entry
	maxSize int
	nextID  uint64
	secrets []string
	subs    map[chan Entry]struct{}
	echoFn  func(Entry)
}

// NewRingBuffer creates a bounded log buffer that redacts any non-empty secrets.
func NewRingBuffer(maxSize int, secrets []string) *RingBuffer {
	if maxSize <= 0 {
		maxSize = 2000
	}
	cleanSecrets := make([]string, 0, len(secrets))
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if len(s) >= 6 {
			cleanSecrets = append(cleanSecrets, s)
		}
	}
	return &RingBuffer{
		entries: make([]Entry, 0, maxSize),
		maxSize: maxSize,
		nextID:  1,
		secrets: cleanSecrets,
		subs:    make(map[chan Entry]struct{}),
	}
}

// SetEcho configures an optional callback invoked for every appended entry (e.g., stdout mirror).
func (rb *RingBuffer) SetEcho(fn func(Entry)) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.echoFn = fn
}

// Redact replaces known secrets and token patterns with [REDACTED].
func (rb *RingBuffer) Redact(msg string) string {
	out := msg
	for _, sec := range rb.secrets {
		if strings.Contains(out, sec) {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	out = tokenFlagRe.ReplaceAllString(out, `${1}[REDACTED]`)
	out = apiKeyRe.ReplaceAllString(out, "nvpn_[REDACTED]")
	out = querySecretRe.ReplaceAllString(out, `${1}[REDACTED]`)
	return out
}

func inferLevel(msg string) string {
	lower := strings.ToLower(msg)
	switch {
	case strings.Contains(lower, "fatal"), strings.Contains(lower, "error"), strings.Contains(lower, "failed"):
		return "error"
	case strings.Contains(lower, "warn"), strings.Contains(lower, "postpon"), strings.Contains(lower, "lost"), strings.Contains(lower, "reconnect"):
		return "warn"
	default:
		return "info"
	}
}

// Add appends a redacted entry and notifies all active SSE subscribers.
func (rb *RingBuffer) Add(source, level, message string) Entry {
	cleanMsg := strings.TrimRight(rb.Redact(message), "\r\n")
	if strings.TrimSpace(cleanMsg) == "" {
		return Entry{}
	}
	if level == "" {
		level = inferLevel(cleanMsg)
	}
	if source == "" {
		source = "portal"
	}

	rb.mu.Lock()
	entry := Entry{
		ID:        rb.nextID,
		Timestamp: time.Now().UTC(),
		Source:    strings.ToLower(source),
		Level:     strings.ToLower(level),
		Message:   cleanMsg,
	}
	rb.nextID++
	if len(rb.entries) >= rb.maxSize {
		copy(rb.entries, rb.entries[1:])
		rb.entries[len(rb.entries)-1] = entry
	} else {
		rb.entries = append(rb.entries, entry)
	}
	echo := rb.echoFn
	for ch := range rb.subs {
		select {
		case ch <- entry:
		default:
			// Slow SSE consumer drops rather than blocking supervision.
		}
	}
	rb.mu.Unlock()

	if echo != nil {
		echo(entry)
	}
	return entry
}

// Addf appends a formatted log line.
func (rb *RingBuffer) Addf(source, level, format string, args ...any) Entry {
	return rb.Add(source, level, fmt.Sprintf(format, args...))
}

// Query returns up to limit recent entries matching optional source and substring search.
func (rb *RingBuffer) Query(source, search string, limit int) []Entry {
	source = strings.ToLower(strings.TrimSpace(source))
	search = strings.ToLower(strings.TrimSpace(search))
	if limit <= 0 || limit > rb.maxSize {
		limit = 300
	}

	rb.mu.RLock()
	defer rb.mu.RUnlock()

	matched := make([]Entry, 0, min(limit, len(rb.entries)))
	for i := len(rb.entries) - 1; i >= 0 && len(matched) < limit; i-- {
		e := rb.entries[i]
		if source != "" && source != "all" && e.Source != source {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(e.Message), search) && !strings.Contains(e.Source, search) {
			continue
		}
		matched = append(matched, e)
	}

	// Reverse to chronological order.
	for i, j := 0, len(matched)-1; i < j; i, j = i+1, j-1 {
		matched[i], matched[j] = matched[j], matched[i]
	}
	return matched
}

// Subscribe registers a buffered channel for new entries.
func (rb *RingBuffer) Subscribe() chan Entry {
	ch := make(chan Entry, 64)
	rb.mu.Lock()
	rb.subs[ch] = struct{}{}
	rb.mu.Unlock()
	return ch
}

// Unsubscribe removes and closes a subscriber channel.
func (rb *RingBuffer) Unsubscribe(ch chan Entry) {
	rb.mu.Lock()
	if _, ok := rb.subs[ch]; ok {
		delete(rb.subs, ch)
		close(ch)
	}
	rb.mu.Unlock()
}
