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

package pxe

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
)

// webConsolePXEOp matches one capability op string in the Web Console's PXE
// op map: a single-quoted "METHOD /api/v1/pxe/..." route template.
var webConsolePXEOp = regexp.MustCompile(`'((?:GET|POST|PUT|DELETE) /api/v1/pxe/[^']*)'`)

// TestOperatorRoutes_WebConsolePXEOps pins the Web Console's PXE controls to
// the operator router (#2062): every op string the page and the device
// dialog gate on (web/src/components/features/pxe/ops.ts) is a route
// template the operator half registers, so a gate never names an op the
// server's capability listing cannot answer.
func TestOperatorRoutes_WebConsolePXEOps(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "..",
		"web", "src", "components", "features", "pxe", "ops.ts"))
	require.NoError(t, err, "the Web Console PXE op map is missing")

	var ops []string
	for _, m := range webConsolePXEOp.FindAllStringSubmatch(string(src), -1) {
		ops = append(ops, m[1])
	}
	require.Len(t, ops, 12, "the PXE op map names the 12 operator ops the Web Console reaches")

	w := response.NewResponseWriter(logging.NewLogger(slog.LevelError, io.Discard), nil)
	r := NewPXERouter(logging.NewLogger(slog.LevelError, io.Discard), nil, w, true)
	operator := registeredPXEPaths(r.RegisterRoutes)

	for _, op := range ops {
		assert.True(t, operator[op], "%s is not an operator route template", op)
	}
}
