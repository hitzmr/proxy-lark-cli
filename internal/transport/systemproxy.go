// Copyright (c) 2026 Lark Technologies Pte. Ltd.
// SPDX-License-Identifier: MIT

package transport

import (
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/http/httpproxy"
)

// systemProxySettings is the OS-level static proxy configuration normalized to
// the httpproxy form. An empty field means "no proxy for that scheme".
type systemProxySettings struct {
	HTTPProxy  string
	HTTPSProxy string
	NoProxy    string
}

// systemProxySource reads the OS proxy configuration. It is indirected through a
// package variable so tests can exercise system-proxy behavior without touching
// the developer's real machine settings.
var systemProxySource = readSystemProxySettings

// systemProxyExclusionsSource reads the OS proxy bypass list. It is separate from
// systemProxySource because an explicitly configured proxy must still honor the
// machine's exclusions when ProxyEnable is off.
var systemProxyExclusionsSource = readSystemProxyExclusions

// systemProxyConfig caches the first OS proxy read. The stdlib env-proxy path is
// equally process-wide, and re-reading the registry per request would add a
// syscall to every hop.
var systemProxyConfig = sync.OnceValues(buildSystemProxyConfig)

// systemProxyTransport caches the proxy-enabled clone of http.DefaultTransport so
// every client keeps sharing one connection pool and TLS session cache.
var systemProxyTransport = sync.OnceValues(buildSystemProxyTransport)

// buildSystemProxyConfig reports the OS proxy settings that should apply to
// outbound traffic. An explicit environment proxy always wins, so
// http.DefaultTransport (ProxyFromEnvironment) keeps its documented priority.
func buildSystemProxyConfig() (systemProxySettings, bool) {
	if key, _ := DetectProxyEnv(); key != "" {
		return systemProxySettings{}, false
	}
	settings, ok := systemProxySource()
	if !ok {
		return systemProxySettings{}, false
	}
	if exclude := noProxyEnv(); exclude != "" {
		settings.NoProxy = joinNoProxy(settings.NoProxy, exclude)
	}
	return settings, true
}

// buildSystemProxyTransport returns a proxy-enabled clone of http.DefaultTransport
// when the OS reports a static proxy, and (nil, false) when system proxy support
// does not apply so callers can fall back to http.DefaultTransport.
func buildSystemProxyTransport() (http.RoundTripper, bool) {
	settings, ok := systemProxyConfig()
	if !ok {
		return nil, false
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, false
	}
	cloned := base.Clone()
	cloned.Proxy = systemProxyFunc(settings)
	return cloned, true
}

// systemProxyFunc adapts httpproxy's URL-based matcher, which implements
// NO_PROXY semantics (domain suffixes, CIDR ranges, "*"), to the
// http.Transport.Proxy signature.
func systemProxyFunc(settings systemProxySettings) func(*http.Request) (*url.URL, error) {
	proxyForURL := (&httpproxy.Config{
		HTTPProxy:  settings.HTTPProxy,
		HTTPSProxy: settings.HTTPSProxy,
		NoProxy:    settings.NoProxy,
	}).ProxyFunc()
	return func(req *http.Request) (*url.URL, error) {
		if req == nil || req.URL == nil {
			return nil, nil
		}
		return proxyForURL(req.URL)
	}
}

// noProxyEnv returns the value of the env var that httpproxy would use to exclude
// hosts from an env-configured proxy, so a system proxy honors it as well.
func noProxyEnv() string {
	if v := os.Getenv("NO_PROXY"); v != "" {
		return v
	}
	return os.Getenv("no_proxy")
}

// joinNoProxy merges two comma-separated exclusion lists. A "*" in either list
// disables proxying entirely, matching httpproxy's single-asterisk semantics.
func joinNoProxy(primary, secondary string) string {
	primary = strings.TrimSpace(primary)
	secondary = strings.TrimSpace(secondary)
	switch {
	case primary == "*" || secondary == "*":
		return "*"
	case primary == "":
		return secondary
	case secondary == "":
		return primary
	default:
		return primary + "," + secondary
	}
}

// parseWinINETProxyServer normalizes the WinINET ProxyServer value into
// httpproxy-ready HTTP and HTTPS proxy URLs. WinINET accepts either a bare
// "host:port" that covers every protocol, or a ';'-separated list of
// "scheme=host:port" entries. HTTPS falls back to the HTTP entry when no
// https-specific one exists, mirroring WinINET's own resolution order.
func parseWinINETProxyServer(raw string) (httpProxy, httpsProxy string) {
	var bare, httpEntry, httpsEntry string
	for _, entry := range strings.Split(raw, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		scheme, value, hasScheme := strings.Cut(entry, "=")
		if !hasScheme {
			bare = normalizeProxyAddr(entry)
			continue
		}
		switch strings.ToLower(strings.TrimSpace(scheme)) {
		case "http":
			httpEntry = normalizeProxyAddr(value)
		case "https":
			httpsEntry = normalizeProxyAddr(value)
		}
	}
	return firstNonEmpty(httpEntry, bare), firstNonEmpty(httpsEntry, httpEntry, bare)
}

// normalizeProxyAddr adds the scheme WinINET omits. httpproxy requires a parseable
// proxy URL, and WinINET is documented to be an HTTP proxy.
func normalizeProxyAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		return raw
	}
	return "http://" + raw
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// parseWinINETProxyOverride converts the WinINET ProxyOverride value (';'
// separated) into the httpproxy NoProxy form (',' separated). "<local>" (bypass
// host names without a dot) has no httpproxy equivalent and is dropped;
// trailing-octet IPv4 wildcards ("10.*.*.*") are rewritten as CIDR because
// httpproxy only understands literal addresses and CIDR ranges. Remaining "*"
// patterns pass through unchanged for httpproxy's domain matcher.
func parseWinINETProxyOverride(raw string) string {
	var out []string
	for _, entry := range strings.Split(raw, ";") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		switch entry {
		case "":
			continue
		case "<local>":
			continue
		case "*":
			return "*"
		}
		out = append(out, expandIPv4Wildcard(entry))
	}
	return strings.Join(out, ",")
}

// expandIPv4Wildcard rewrites a trailing-octet IPv4 wildcard ("10.*.*.*") as the
// equivalent CIDR ("10.0.0.0/8"). Patterns of any other shape are returned
// unchanged so the caller keeps httpproxy's domain matching.
func expandIPv4Wildcard(entry string) string {
	parts := strings.Split(entry, ".")
	if len(parts) != 4 {
		return entry
	}
	prefix := -1
	for i, part := range parts {
		if part == "*" {
			prefix = i * 8
			break
		}
		if n, err := strconv.Atoi(part); err != nil || n < 0 || n > 255 {
			return entry
		}
	}
	// Only trailing wildcards are expressible as a CIDR; mixed patterns such as
	// "10.*.1.*" are not a contiguous prefix.
	if prefix <= 0 {
		return entry
	}
	for _, part := range parts[prefix/8:] {
		if part != "*" {
			return entry
		}
	}
	cidr := make([]string, 4)
	for i := range cidr {
		if i < prefix/8 {
			cidr[i] = parts[i]
			continue
		}
		cidr[i] = "0"
	}
	return strings.Join(cidr, ".") + "/" + strconv.Itoa(prefix)
}
