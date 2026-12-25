// SPDX-License-Identifier: Apache-2.0

package graphql

import (
	"fmt"
	"sync"
)

// SubscriberSet fans topology changes out to connected clients.
//
// It is BOUNDED and it DISCONNECTS a subscriber that falls behind rather than
// silently skipping it. A security engineer looking at a graph that quietly
// missed a deletion would draw a conclusion from a view that no longer matches
// reality, which is worse than an obvious disconnect.
type SubscriberSet struct {
	mu      sync.Mutex
	subs    map[int]*subscriber
	nextID  int
	cap     int
	dropped uint64
}

type subscriber struct {
	ch     chan *TopologyEvent
	scope  string
	level  Level
	closed bool
}

// NewSubscriberSet builds a set with a hard cap.
func NewSubscriberSet(cap int) *SubscriberSet {
	if cap <= 0 {
		cap = 32
	}
	return &SubscriberSet{subs: make(map[int]*subscriber), cap: cap}
}

// Subscribe registers a subscriber.
//
// `scope` is required: a subscription without one would receive the whole
// cluster, and a browser tab left open would then be a standing fan-out of
// every edge on every tick.
func (s *SubscriberSet) Subscribe(scope string, level Level) (<-chan *TopologyEvent, func(), error) {
	if scope == "" {
		return nil, nil, fmt.Errorf("scope is required: a subscription without one would receive the whole cluster")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.subs) >= s.cap {
		return nil, nil, fmt.Errorf("subscriber cap reached (%d)", s.cap)
	}

	id := s.nextID
	s.nextID++
	sub := &subscriber{ch: make(chan *TopologyEvent, 64), scope: scope, level: level}
	s.subs[id] = sub

	cancel := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if cur, ok := s.subs[id]; ok && !cur.closed {
			cur.closed = true
			close(cur.ch)
		}
		delete(s.subs, id)
	}

	return sub.ch, cancel, nil
}

// Target is one distinct subscription shape.
type Target struct {
	Scope string
	Level Level
}

// Targets returns the distinct (scope, level) pairs currently subscribed.
//
// The publisher needs this because a view is a FUNCTION of both: an event built
// for scope "*" at namespace level is not a valid event for a subscriber
// watching one namespace at pod level, and sending it anyway would silently
// show that subscriber a different graph than it asked for.
//
// The publisher previously emitted only scope "*" at namespace level, so every
// other subscriber received its snapshot and then silence forever -- a UI that
// connects, renders once, and never updates, with no error anywhere.
func (s *SubscriberSet) Targets() []Target {
	s.mu.Lock()
	defer s.mu.Unlock()

	seen := make(map[Target]struct{}, len(s.subs))
	out := make([]Target, 0, len(s.subs))
	for _, sub := range s.subs {
		if sub.closed {
			continue
		}
		t := Target{Scope: sub.scope, Level: sub.level}
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

// Publish delivers an event to every matching subscriber.
func (s *SubscriberSet) Publish(ev *TopologyEvent, scope string, level Level) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, sub := range s.subs {
		if sub.closed || sub.scope != scope || sub.level != level {
			continue
		}

		select {
		case sub.ch <- ev:
		default:
			// Fell behind. Disconnect rather than skip: a gap must be visible.
			sub.closed = true
			close(sub.ch)
			delete(s.subs, id)
			s.dropped++
		}
	}
}

// Count returns how many subscribers are connected.
func (s *SubscriberSet) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.subs)
}

// Dropped returns how many subscribers were disconnected for falling behind.
func (s *SubscriberSet) Dropped() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.dropped
}
