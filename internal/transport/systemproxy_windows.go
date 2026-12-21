//go:build windows

// Copyright (c) 2026 Lark Technologies Pte. Ltd.
// SPDX-License-Identifier: MIT

package transport

import "golang.org/x/sys/windows/registry"

// winINETSettingsKey is the per-user WinINET (LAN) proxy configuration that
// Windows applications and the Settings UI write. Go's net/http only reads
// HTTP(S)_PROXY from the environment, so this key is the only way to honor the
// system proxy configuration on Windows.
const winINETSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// readSystemProxySettings returns the WinINET static proxy configuration.
//
// Ceiling: only the static LAN proxy is read. PAC scripts (AutoConfigURL), proxy
// credentials, and per-connection (dial-up/VPN) settings are not supported; those
// require script execution or host-local credential lookup, so callers must
// configure HTTP(S)_PROXY explicitly instead. When ProxyEnable is off, or the
// value cannot be parsed, (zero, false) keeps direct egress.
func readSystemProxySettings() (systemProxySettings, bool) {
	key, err := registry.OpenKey(registry.CURRENT_USER, winINETSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return systemProxySettings{}, false
	}
	defer key.Close()

	enabled, _, err := key.GetIntegerValue("ProxyEnable")
	if err != nil || enabled == 0 {
		return systemProxySettings{}, false
	}
	server, _, err := key.GetStringValue("ProxyServer")
	if err != nil {
		return systemProxySettings{}, false
	}
	httpProxy, httpsProxy := parseWinINETProxyServer(server)
	if httpProxy == "" && httpsProxy == "" {
		return systemProxySettings{}, false
	}
	return systemProxySettings{
		HTTPProxy:  httpProxy,
		HTTPSProxy: httpsProxy,
		NoProxy:    readSystemProxyExclusions(),
	}, true
}

// readSystemProxyExclusions returns the WinINET ProxyOverride value as an
// httpproxy exclusion list, independently of ProxyEnable.
//
// The split matters for an explicitly configured proxy: a machine whose operator
// turned the system proxy off still records the corporate bypass list, and that
// list is what keeps internal hosts (package registry, intranet) off the proxy.
// A missing value, or an unreadable key, yields "" (no exclusions).
func readSystemProxyExclusions() string {
	key, err := registry.OpenKey(registry.CURRENT_USER, winINETSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer key.Close()

	override, _, err := key.GetStringValue("ProxyOverride")
	if err != nil {
		return ""
	}
	return parseWinINETProxyOverride(override)
}
