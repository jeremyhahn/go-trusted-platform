// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package kms

import (
	"math"
	"strconv"
	"testing"
)

// TestListKeysPage_MaximumIntQueryValuesDoNotOverflow pins Codex round 3
// (#1906): cursor and limit are arbitrary non-negative ints, so start+limit
// must never be computed where it can overflow. Every page stays inside
// [0, total] and a page that reaches the end reports no more.
func TestListKeysPage_MaximumIntQueryValuesDoNotOverflow(t *testing.T) {
	maxInt := strconv.Itoa(math.MaxInt)
	cases := []struct {
		name       string
		total      int
		limit      int
		cursor     string
		start, end int
		more       bool
	}{
		{"cursor 1, max limit", 5, math.MaxInt, "1", 1, 5, false},
		{"cursor 0, max limit", 5, math.MaxInt, "0", 0, 5, false},
		{"max cursor, max limit", 5, math.MaxInt, maxInt, 5, 5, false},
		{"max cursor, limit 2", 5, 2, maxInt, 5, 5, false},
		{"cursor 1, max-1 limit", 5, math.MaxInt - 1, "1", 1, 5, false},
		{"cursor 1, limit 2", 5, 2, "1", 1, 3, true},
		{"cursor 3, limit 2 ends exactly", 5, 2, "3", 3, 5, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start, end, next, more, ok := listKeysPage(tc.total, tc.limit, tc.cursor)
			if !ok {
				t.Fatalf("listKeysPage refused a valid query")
			}
			if start != tc.start || end != tc.end || more != tc.more {
				t.Fatalf("listKeysPage = start %d end %d more %v; want %d %d %v", start, end, more, tc.start, tc.end, tc.more)
			}
			if start < 0 || end < start || end > tc.total {
				t.Fatalf("page [%d, %d) leaves [0, %d]", start, end, tc.total)
			}
			if more && next != strconv.Itoa(end) {
				t.Fatalf("next = %q, want %d", next, end)
			}
			if !more && next != "" {
				t.Fatalf("a last page carries next %q", next)
			}
		})
	}
}
