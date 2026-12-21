// Copyright (c) 2026 Lark Technologies Pte. Ltd.
// SPDX-License-Identifier: MIT

package transport

import (
	"os"
	"sync"
	"testing"
)

// resetSystemProxyState clears the process-wide caches so a test can change
// systemProxySource / systemProxyExclusionsSource and observe the effect.
func resetSystemProxyState() {
	systemProxyConfig = sync.OnceValues(buildSystemProxyConfig)
	systemProxyTransport = sync.OnceValues(buildSystemProxyTransport)
}

// TestMain pins OS proxy detection to "not configured" for the whole package. A
// developer or CI machine with a real system proxy configured would otherwise
// change what Shared() does and make unrelated assertions environment-dependent.
func TestMain(m *testing.M) {
	systemProxySource = func() (systemProxySettings, bool) {
		return systemProxySettings{}, false
	}
	// The real proxy bypass list must not leak into tests either: a machine with
	// corporate exclusions configured would change what the transport excludes.
	systemProxyExclusionsSource = func() string { return "" }
	resetSystemProxyState()
	os.Exit(m.Run())
}
