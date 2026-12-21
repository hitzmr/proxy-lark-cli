// Copyright (c) 2026 Lark Technologies Pte. Ltd.
// SPDX-License-Identifier: MIT

package envvars

const (
	CliAppID                   = "LARKSUITE_CLI_APP_ID"
	CliAppSecret               = "LARKSUITE_CLI_APP_SECRET"
	CliBrand                   = "LARKSUITE_CLI_BRAND"
	CliUserAccessToken         = "LARKSUITE_CLI_USER_ACCESS_TOKEN"
	CliTenantAccessToken       = "LARKSUITE_CLI_TENANT_ACCESS_TOKEN"
	CliTenantAccessTokenSource = "LARKSUITE_CLI_TENANT_ACCESS_TOKEN_SOURCE"
	CliDefaultAs               = "LARKSUITE_CLI_DEFAULT_AS"
	CliProfile                 = "LARKSUITE_CLI_PROFILE"
	CliStrictMode              = "LARKSUITE_CLI_STRICT_MODE"

	// Sidecar proxy (auth proxy mode)
	CliAuthProxy = "LARKSUITE_CLI_AUTH_PROXY" // sidecar HTTP address, e.g. "http://127.0.0.1:16384"
	CliProxyKey  = "LARKSUITE_CLI_PROXY_KEY"  // HMAC signing key shared with sidecar

	// Content safety scanning mode
	CliContentSafetyMode = "LARKSUITE_CLI_CONTENT_SAFETY_MODE"

	CliAgentName  = "LARKSUITE_CLI_AGENT_NAME"
	CliAgentTrace = "LARKSUITE_CLI_AGENT_TRACE"

	CliProxyEnable  = "LARKSUITE_CLI_PROXY_ENABLE"
	CliProxyAddress = "LARKSUITE_CLI_PROXY_ADDRESS"
	// CliProxyAllowedHosts widens the fixed-proxy host policy beyond loopback.
	// It is a comma-separated host list; "*.example.com" matches subdomains. The
	// field-staff fleet reaches the network through a corporate proxy host, and
	// install-time provisioning writes that host here explicitly.
	CliProxyAllowedHosts = "LARKSUITE_CLI_PROXY_ALLOWED_HOSTS"
	CliCAPath            = "LARKSUITE_CLI_CA_PATH"
)
