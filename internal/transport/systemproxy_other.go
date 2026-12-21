//go:build !windows

// Copyright (c) 2026 Lark Technologies Pte. Ltd.
// SPDX-License-Identifier: MIT

package transport

// readSystemProxySettings reports no OS-level proxy. Proxy autodetection from the
// desktop environment is out of scope; on these platforms HTTP(S)_PROXY is the
// documented configuration surface.
func readSystemProxySettings() (systemProxySettings, bool) {
	return systemProxySettings{}, false
}

// readSystemProxyExclusions reports no OS-level proxy bypass list. NO_PROXY is the
// documented exclusion surface on these platforms.
func readSystemProxyExclusions() string {
	return ""
}
