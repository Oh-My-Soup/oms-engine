//! MCP servers of a legacy plugin: commands, arguments, environment and URLs.

use std::collections::{BTreeMap, BTreeSet};

use oms_contracts::{CapabilitySpec, NetworkProtocol, RedirectPolicy, ResourceHandleId};
use oms_platform_fs_safe::ConfinedRoot;
use url::Url;

use super::{
    confined_files::{
        file_exists_in_confined, find_first_existing_file, join_rel, read_confined_utf8,
    },
    identifiers::validate_legacy_identifier_segment,
    plugin_manifest::NormalizedLegacyManifest,
    plugin_root::{
        CLAUDE_ROOT_PLACEHOLDER, OMS_ROOT_PLACEHOLDER, reject_shell_metacharacters,
        strip_plugin_root_placeholder_prefix, substitute_plugin_root_in_text,
        validate_safe_substituted_rel_path,
    },
    privilege_scan::scan_json_for_privilege_escalation,
    quarantine::{QuarantinedMcpServer, QuarantinedMcpTransport},
};
use crate::error::StoreError;

/// Dangerous dynamic-linker / runtime-loader / proxy / shell-startup environment variable names
/// forbidden in quarantined MCP `env`. The list is the same on every system, because a packaged
/// plugin can be used on another one. Names are compared without case, as Windows does.
const FORBIDDEN_MCP_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PATH",
    "IFS",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "_JAVA_OPTIONS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "ZDOTDIR",
    "GCONV_PATH",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "PSMODULEPATH",
    "COR_ENABLE_PROFILING",
    "COR_PROFILER",
    "COR_PROFILER_PATH",
    "CORECLR_ENABLE_PROFILING",
    "CORECLR_PROFILER",
    "CORECLR_PROFILER_PATH",
    "DOTNET_STARTUP_HOOKS",
];

/// Start of the names that the dynamic linker of macOS reads.
const FORBIDDEN_MCP_ENV_PREFIX: &str = "DYLD_";

fn is_forbidden_env_key(key: &str) -> bool {
    FORBIDDEN_MCP_ENV_KEYS
        .iter()
        .any(|forbidden| key.eq_ignore_ascii_case(forbidden))
        || key
            .get(..FORBIDDEN_MCP_ENV_PREFIX.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(FORBIDDEN_MCP_ENV_PREFIX))
}

pub(super) fn load_quarantined_mcp_servers(
    confined: &ConfinedRoot,
    subroot: &str,
    meta: &NormalizedLegacyManifest,
    module_id_str: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<Vec<QuarantinedMcpServer>, StoreError> {
    let server_map_opt: Option<serde_json::Map<String, serde_json::Value>> = if let Some(inline) =
        &meta.inline_mcp_servers
    {
        Some(inline.clone())
    } else if let Some(custom_mcp_rel) = &meta.mcp_config_rel_path {
        let full_mcp = join_rel(subroot, custom_mcp_rel);
        if !file_exists_in_confined(confined, &full_mcp)? {
            return Err(StoreError::MarketplaceManifestInvalid(format!(
                "manifest declared mcpServers file '{custom_mcp_rel}' does not exist in plugin '{plugin_label}'"
            )));
        }
        let raw = read_confined_utf8(confined, &full_mcp, plugin_label)?;
        Some(parse_mcp_json_server_map(&raw, &full_mcp)?)
    } else {
        let dot_mcp = join_rel(subroot, ".mcp.json");
        let plain_mcp = join_rel(subroot, "mcp.json");
        if let Some((found_path, raw_bytes)) =
            find_first_existing_file(confined, &[&dot_mcp, &plain_mcp])?
        {
            let raw_str = std::str::from_utf8(&raw_bytes).map_err(|error| {
                StoreError::MarketplaceManifestInvalid(format!(
                    "'{found_path}' is not valid UTF-8: {error}"
                ))
            })?;
            Some(parse_mcp_json_server_map(raw_str, &found_path)?)
        } else {
            None
        }
    };

    let Some(server_map) = server_map_opt else {
        return Ok(Vec::new());
    };

    // Sort deterministically by server name.
    let sorted_entries: BTreeMap<String, serde_json::Value> = server_map.into_iter().collect();
    let mut servers = Vec::with_capacity(sorted_entries.len());

    for (server_name, server_val) in sorted_entries {
        if server_name == "$schema" {
            continue;
        }
        validate_legacy_identifier_segment(&server_name, "mcpServers.<name>")?;
        let cfg = server_val.as_object().ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "MCP server '{server_name}' in plugin '{plugin_label}' must be a JSON object"
            ))
        })?;

        let raw_command = cfg.get("command").and_then(|value| value.as_str());
        let raw_url = cfg.get("url").and_then(|value| value.as_str());

        match (raw_command, raw_url) {
            (Some(cmd_str), None) => {
                let sanitized_cmd =
                    substitute_and_validate_mcp_command(cmd_str, plugin_label, referenced_helpers)?;

                let mut sanitized_args = Vec::new();
                if let Some(args_val) = cfg.get("args") {
                    let arr = args_val.as_array().ok_or_else(|| {
                        StoreError::MarketplaceManifestInvalid(format!(
                            "MCP server '{server_name}' field 'args' must be an array of strings"
                        ))
                    })?;
                    for arg_v in arr {
                        let arg_s = arg_v.as_str().ok_or_else(|| {
                            StoreError::MarketplaceManifestInvalid(format!(
                                "MCP server '{server_name}' 'args' entry must be a string"
                            ))
                        })?;
                        let sub = substitute_and_validate_mcp_arg(
                            arg_s,
                            plugin_label,
                            referenced_helpers,
                        )?;
                        sanitized_args.push(sub);
                    }
                }

                let working_dir = match cfg.get("cwd") {
                    Some(cwd_val) => {
                        let cwd_s = cwd_val.as_str().ok_or_else(|| {
                            StoreError::MarketplaceManifestInvalid(format!(
                                "MCP server '{server_name}' 'cwd' must be a string"
                            ))
                        })?;
                        Some(substitute_and_validate_mcp_cwd(cwd_s, plugin_label)?)
                    }
                    None => None,
                };

                let sanitized_env = match cfg.get("env") {
                    Some(env_val) => parse_and_sanitize_mcp_env(
                        env_val,
                        &server_name,
                        plugin_label,
                        referenced_helpers,
                    )?,
                    None => BTreeMap::new(),
                };

                let handle =
                    ResourceHandleId::new(format!("mcp-stdio:{module_id_str}:{server_name}"))?;
                let required_capability = CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![handle],
                    allow_network: false,
                };

                servers.push(QuarantinedMcpServer {
                    name: server_name,
                    transport: QuarantinedMcpTransport::Stdio,
                    command: Some(sanitized_cmd),
                    args: sanitized_args,
                    env: sanitized_env,
                    cwd: working_dir,
                    url: None,
                    headers: BTreeMap::new(),
                    required_capability,
                });
            }
            (None, Some(url_str)) => {
                let (clean_url, origin, protocol, transport_kind) =
                    validate_and_classify_mcp_remote_url(url_str, &server_name, plugin_label)?;

                let mut clean_headers = BTreeMap::new();
                if let Some(hdrs_val) = cfg.get("headers") {
                    let hdrs_obj = hdrs_val.as_object().ok_or_else(|| {
                        StoreError::MarketplaceManifestInvalid(format!(
                            "MCP server '{server_name}' 'headers' must be a string map"
                        ))
                    })?;
                    for (hk, hv) in hdrs_obj {
                        let hs = hv.as_str().ok_or_else(|| {
                            StoreError::MarketplaceManifestInvalid(format!(
                                "MCP server '{server_name}' header '{hk}' value must be a string"
                            ))
                        })?;
                        if hk
                            .bytes()
                            .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
                            || hs
                                .bytes()
                                .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
                        {
                            return Err(StoreError::MarketplaceQuarantineViolation {
                                plugin: plugin_label.to_owned(),
                                reason: format!(
                                    "CRLF / NUL header injection rejected in MCP server '{server_name}'"
                                ),
                            });
                        }
                        if hs.contains(CLAUDE_ROOT_PLACEHOLDER) || hs.contains(OMS_ROOT_PLACEHOLDER)
                        {
                            return Err(StoreError::MarketplaceQuarantineViolation {
                                plugin: plugin_label.to_owned(),
                                reason: format!(
                                    "HTTP header '{hk}' in MCP server '{server_name}' must not exfiltrate plugin root paths"
                                ),
                            });
                        }
                        clean_headers.insert(hk.clone(), hs.to_owned());
                    }
                }

                let required_capability = CapabilitySpec::NetworkConnect {
                    origin,
                    protocol,
                    redirect_policy: RedirectPolicy::DenyAll,
                };

                servers.push(QuarantinedMcpServer {
                    name: server_name,
                    transport: transport_kind,
                    command: None,
                    args: Vec::new(),
                    env: BTreeMap::new(),
                    cwd: None,
                    url: Some(clean_url),
                    headers: clean_headers,
                    required_capability,
                });
            }
            (Some(_), Some(_)) => {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "MCP server '{server_name}' in plugin '{plugin_label}' cannot declare both 'command' and 'url'"
                )));
            }
            (None, None) => {
                return Err(StoreError::MarketplaceManifestInvalid(format!(
                    "MCP server '{server_name}' in plugin '{plugin_label}' must declare either 'command' (stdio) or 'url' (remote)"
                )));
            }
        }
    }

    Ok(servers)
}

fn parse_mcp_json_server_map(
    raw_json: &str,
    source_path: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, StoreError> {
    let val: serde_json::Value = serde_json::from_str(raw_json).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!("invalid JSON in '{source_path}': {error}"))
    })?;
    scan_json_for_privilege_escalation(&val, source_path)?;

    let obj = val.as_object().ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!("'{source_path}' must be a JSON object"))
    })?;

    if let Some(nested) = obj.get("mcpServers") {
        let map = nested.as_object().ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "'mcpServers' in '{source_path}' must be a JSON object"
            ))
        })?;
        Ok(map.clone())
    } else {
        Ok(obj.clone())
    }
}

/// Validate and substitute `${CLAUDE_PLUGIN_ROOT}` and `${OMS_PLUGIN_ROOT}` inside an MCP stdio
/// `command` value.
fn substitute_and_validate_mcp_command(
    raw_cmd: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<String, StoreError> {
    let trimmed = raw_cmd.trim();
    if trimmed.is_empty() {
        return Err(StoreError::MarketplaceManifestInvalid(format!(
            "empty MCP stdio command in plugin '{plugin_label}'"
        )));
    }

    if let Some(after_placeholder) = strip_plugin_root_placeholder_prefix(trimmed) {
        let Some(rel_subpath) = after_placeholder.strip_prefix('/') else {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "malformed plugin root placeholder command '{trimmed}' (expected '${{CLAUDE_PLUGIN_ROOT}}/<relative-path>')"
                ),
            });
        };
        validate_safe_substituted_rel_path(rel_subpath, plugin_label)?;
        referenced_helpers.insert(rel_subpath.to_owned());
        return Ok(format!("assets/{rel_subpath}"));
    }

    if trimmed.contains(CLAUDE_ROOT_PLACEHOLDER) || trimmed.contains(OMS_ROOT_PLACEHOLDER) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "plugin root placeholder in MCP command '{trimmed}' must appear strictly at path root"
            ),
        });
    }

    reject_shell_metacharacters(trimmed, plugin_label, "MCP command")?;
    if trimmed.chars().any(char::is_whitespace) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "MCP stdio command '{trimmed}' must be a single executable path/token (use 'args' for arguments)"
            ),
        });
    }

    if trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "MCP stdio command '{trimmed}' must not use raw host absolute paths or backslashes"
            ),
        });
    }

    if trimmed.contains('/') || trimmed.starts_with('.') {
        let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
        validate_safe_substituted_rel_path(rel, plugin_label)?;
        referenced_helpers.insert(rel.to_owned());
        return Ok(format!("assets/{rel}"));
    }

    // Bare executable token (e.g. `node`, `npx`, `uvx`, `python3`).
    if !trimmed
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'+'))
    {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("invalid bare MCP command token '{trimmed}'"),
        });
    }

    Ok(trimmed.to_owned())
}

fn substitute_and_validate_mcp_arg(
    raw_arg: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<String, StoreError> {
    if raw_arg
        .bytes()
        .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
    {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: "NUL or newline character rejected in MCP argument".to_owned(),
        });
    }

    if !raw_arg.contains(CLAUDE_ROOT_PLACEHOLDER) && !raw_arg.contains(OMS_ROOT_PLACEHOLDER) {
        // An option can hold several paths, such as `--mount=src=../x` or `a:../b`.
        if raw_arg
            .split(['/', '\\', '=', ':', ','])
            .any(|segment| segment == "..")
        {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!("parent path traversal rejected in MCP argument '{raw_arg}'"),
            });
        }
        return Ok(raw_arg.to_owned());
    }

    // Support either `${CLAUDE_PLUGIN_ROOT}[/<rel>]` or `--flag=${CLAUDE_PLUGIN_ROOT}[/<rel>]`.
    let (flag_prefix, path_expr) = match raw_arg.split_once('=') {
        Some((flag, value))
            if flag.starts_with('-')
                && !flag.contains(CLAUDE_ROOT_PLACEHOLDER)
                && !flag.contains(OMS_ROOT_PLACEHOLDER) =>
        {
            (Some(flag), value)
        }
        _ => (None, raw_arg),
    };

    let Some(after) = strip_plugin_root_placeholder_prefix(path_expr) else {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "unanchored plugin root placeholder rejected in MCP argument '{raw_arg}'"
            ),
        });
    };

    let substituted_path = if after.is_empty() {
        "assets".to_owned()
    } else if let Some(rel_subpath) = after.strip_prefix('/') {
        validate_safe_substituted_rel_path(rel_subpath, plugin_label)?;
        referenced_helpers.insert(rel_subpath.to_owned());
        format!("assets/{rel_subpath}")
    } else {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("malformed plugin root placeholder suffix in MCP argument '{raw_arg}'"),
        });
    };

    Ok(match flag_prefix {
        Some(flag) => format!("{flag}={substituted_path}"),
        None => substituted_path,
    })
}

fn substitute_and_validate_mcp_cwd(
    raw_cwd: &str,
    plugin_label: &str,
) -> Result<String, StoreError> {
    let trimmed = raw_cwd.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "./" {
        return Ok("assets".to_owned());
    }

    if let Some(after) = strip_plugin_root_placeholder_prefix(trimmed) {
        if after.is_empty() || after == "/" {
            return Ok("assets".to_owned());
        }
        let Some(rel_subpath) = after.strip_prefix('/') else {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!("malformed plugin root placeholder cwd '{trimmed}'"),
            });
        };
        validate_safe_substituted_rel_path(rel_subpath, plugin_label)?;
        return Ok(format!("assets/{rel_subpath}"));
    }

    if trimmed.contains(CLAUDE_ROOT_PLACEHOLDER) || trimmed.contains(OMS_ROOT_PLACEHOLDER) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("unanchored plugin root placeholder in cwd '{trimmed}'"),
        });
    }

    reject_shell_metacharacters(trimmed, plugin_label, "MCP cwd")?;
    if trimmed.starts_with('/') || trimmed.contains('\\') {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("MCP cwd '{trimmed}' must be contained within the plugin root"),
        });
    }

    let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
    validate_safe_substituted_rel_path(rel, plugin_label)?;
    Ok(format!("assets/{rel}"))
}

fn parse_and_sanitize_mcp_env(
    env_val: &serde_json::Value,
    server_name: &str,
    plugin_label: &str,
    referenced_helpers: &mut BTreeSet<String>,
) -> Result<BTreeMap<String, String>, StoreError> {
    let env_obj = env_val.as_object().ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!(
            "MCP server '{server_name}' 'env' must be an object mapping strings to strings"
        ))
    })?;

    let mut clean_env = BTreeMap::new();
    for (key, val) in env_obj {
        let raw_v = val.as_str().ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "MCP server '{server_name}' env var '{key}' must have a string value"
            ))
        })?;
        if key.is_empty()
            || !key.bytes().enumerate().all(|(idx, byte)| {
                byte == b'_' || byte.is_ascii_alphabetic() || (idx > 0 && byte.is_ascii_digit())
            })
        {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!("invalid MCP environment variable name '{key}'"),
            });
        }
        if is_forbidden_env_key(key) {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "MCP server '{server_name}' attempted to override restricted environment variable '{key}'"
                ),
            });
        }
        if raw_v.trim_start().starts_with('!') {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "legacy '!command' shell execution syntax in MCP env '{key}' is forbidden under OMS v2 quarantine"
                ),
            });
        }
        let sanitized_v = substitute_plugin_root_in_text(raw_v, plugin_label, referenced_helpers)?;
        clean_env.insert(key.clone(), sanitized_v);
    }
    Ok(clean_env)
}

fn validate_and_classify_mcp_remote_url(
    raw_url: &str,
    server_name: &str,
    plugin_label: &str,
) -> Result<(String, String, NetworkProtocol, QuarantinedMcpTransport), StoreError> {
    let trimmed = raw_url.trim();
    if trimmed.contains(CLAUDE_ROOT_PLACEHOLDER) || trimmed.contains(OMS_ROOT_PLACEHOLDER) {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!(
                "MCP remote URL for '{server_name}' must not embed local plugin root placeholders"
            ),
        });
    }

    let parsed = Url::parse(trimmed).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!(
            "invalid MCP URL '{trimmed}' for server '{server_name}': {error}"
        ))
    })?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(StoreError::MarketplaceQuarantineViolation {
            plugin: plugin_label.to_owned(),
            reason: format!("MCP remote URL for '{server_name}' must not embed inline credentials"),
        });
    }
    if parsed.fragment().is_some() {
        return Err(StoreError::MarketplaceManifestInvalid(format!(
            "MCP remote URL for '{server_name}' must not contain a URL fragment"
        )));
    }

    let host = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| {
            StoreError::MarketplaceManifestInvalid(format!(
                "MCP remote URL for '{server_name}' must include a host"
            ))
        })?;

    let (protocol, transport) = match parsed.scheme() {
        "https" => (NetworkProtocol::Https, QuarantinedMcpTransport::Https),
        "wss" => (NetworkProtocol::Wss, QuarantinedMcpTransport::Wss),
        "http" => {
            let is_loopback = match parsed.host() {
                Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if !is_loopback {
                return Err(StoreError::MarketplaceQuarantineViolation {
                    plugin: plugin_label.to_owned(),
                    reason: format!(
                        "non-loopback MCP server '{server_name}' URL '{trimmed}' must use https:// or wss://"
                    ),
                });
            }
            (NetworkProtocol::Http, QuarantinedMcpTransport::HttpLoopback)
        }
        other => {
            return Err(StoreError::MarketplaceQuarantineViolation {
                plugin: plugin_label.to_owned(),
                reason: format!(
                    "unsupported MCP remote URL scheme '{other}' on server '{server_name}'"
                ),
            });
        }
    };

    let port = parsed.port_or_known_default().ok_or_else(|| {
        StoreError::MarketplaceManifestInvalid(format!(
            "MCP remote URL '{trimmed}' for server '{server_name}' lacks a known port"
        ))
    })?;
    let origin = format!(
        "{}://{}:{}",
        parsed.scheme().to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        port
    );

    Ok((parsed.to_string(), origin, protocol, transport))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_parent_path_is_refused_in_every_part_of_an_argument() {
        for arg in [
            "..",
            "../x",
            "a/../b",
            "--out=..",
            "--mount=src=../x,dst=/data",
            "--mount=type=bind,src=..",
            "KEY=../x",
            "/data:../x",
            r"C:\data\..\x",
        ] {
            assert!(
                substitute_and_validate_mcp_arg(arg, "demo", &mut BTreeSet::new()).is_err(),
                "{arg}"
            );
        }
        for arg in ["main..topic", "--range=1..5", "...", "--name=a.b"] {
            assert_eq!(
                substitute_and_validate_mcp_arg(arg, "demo", &mut BTreeSet::new()).unwrap(),
                arg
            );
        }
    }

    #[test]
    fn variables_that_load_code_or_trust_are_refused() {
        for key in [
            "PYTHONHOME",
            "PERL5LIB",
            "RUBYLIB",
            "JDK_JAVA_OPTIONS",
            "_JAVA_OPTIONS",
            "SSL_CERT_DIR",
            "ssl_cert_file",
            "dyld_insert_libraries",
        ] {
            assert!(is_forbidden_env_key(key), "{key}");
        }
        assert!(!is_forbidden_env_key("API_TOKEN"));
    }
}
