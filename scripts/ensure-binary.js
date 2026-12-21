// Copyright (c) 2026 Lark Technologies Pte. Ltd.
// SPDX-License-Identifier: MIT

// Postinstall entry for the locally packaged fork.
//
// Two jobs:
//  1. Install-time proxy provisioning. Field-staff machines reach the network
//     through a different proxy host than campus machines, so the installer
//     accepts the address once and persists it as the CLI's proxy plugin config.
//     Campus machines pass nothing and keep the OS (WinINET) proxy detection.
//  2. Keep the binary usable. This package ships bin/lark-cli[.exe] inside the
//     tarball, so nothing is downloaded. install.js is only a fallback for a
//     partially extracted package, because downloading the upstream release
//     would overwrite the fork's binary.
const fs = require("fs");
const os = require("os");
const path = require("path");
const { execFileSync } = require("child_process");

const PROXY_CONFIG_FILE = "proxy_config.json";

// proxyFromEnv returns the install-time proxy address, accepting both the plain
// environment variable and the `--lark-cli-proxy=<url>` npm flag (which npm
// forwards to lifecycle scripts as npm_config_lark_cli_proxy).
function proxyFromEnv(env) {
  const raw =
    (env.npm_config_lark_cli_proxy || "").trim() ||
    (env.LARKSUITE_CLI_PROXY_ADDRESS || "").trim();
  return raw;
}

function configDir(env) {
  const override = (env.LARKSUITE_CLI_CONFIG_DIR || "").trim();
  return override || path.join(os.homedir(), ".lark-cli");
}

// persistProxy validates raw and writes <configDir>/proxy_config.json. The proxy
// host is recorded in the allowlist because the CLI only accepts a non-loopback
// fixed proxy that the operator named explicitly.
function persistProxy(raw, dir) {
  let url;
  try {
    url = new URL(raw);
  } catch (_) {
    throw new Error(`not a URL: ${raw}`);
  }
  if (url.protocol !== "http:") {
    throw new Error(`scheme must be http, got ${url.protocol}`);
  }
  if (!url.hostname) {
    throw new Error("missing host");
  }

  const desired = {
    LARKSUITE_CLI_PROXY_ENABLE: true,
    LARKSUITE_CLI_PROXY_ADDRESS: raw,
    LARKSUITE_CLI_PROXY_ALLOWED_HOSTS: [url.hostname],
  };
  const target = path.join(dir, PROXY_CONFIG_FILE);

  let existing = null;
  try {
    existing = JSON.parse(fs.readFileSync(target, "utf8"));
  } catch (_) {
    // Missing or unreadable: rewritten below.
  }
  if (existing && JSON.stringify(existing) === JSON.stringify(desired)) {
    return target;
  }

  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  fs.writeFileSync(target, JSON.stringify(desired, null, 2) + "\n", { mode: 0o600 });
  return target;
}

function ensureBinary() {
  const ext = process.platform === "win32" ? ".exe" : "";
  const binDir = path.join(__dirname, "..", "bin");
  const bin = path.join(binDir, "lark-cli" + ext);

  if (fs.existsSync(bin)) {
    try {
      fs.chmodSync(bin, 0o755);
    } catch (_) {
      // Windows ignores the mode; a failure here must not break the install.
    }
    return;
  }

  console.warn(
    "[lark-cli] binary missing from the package, falling back to the upstream downloader"
  );
  execFileSync(process.execPath, [path.join(__dirname, "install.js")], {
    stdio: "inherit",
  });
}

function main() {
  const raw = proxyFromEnv(process.env);
  if (raw) {
    try {
      const target = persistProxy(raw, configDir(process.env));
      console.log(`[lark-cli] proxy configured: ${raw} (saved to ${target})`);
    } catch (err) {
      console.error(
        `[lark-cli] refusing proxy "${raw}": ${err.message}\n` +
          "Fix the value and reinstall, for example:\n" +
          "  npm i -g lark-cli-tk --lark-cli-proxy=http://proxy.example.com:8080"
      );
      process.exit(1);
    }
  }
  ensureBinary();
}

if (require.main === module) {
  main();
}

module.exports = { proxyFromEnv, persistProxy, configDir };
