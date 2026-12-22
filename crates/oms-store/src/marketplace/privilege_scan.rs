//! Rejects legacy manifests that claim authority for themselves.

use oms_contracts::{ModuleTransport, TrustClass};

use crate::error::StoreError;

/// Forbidden authority-spoofing keys inside untrusted legacy JSON manifests.
const FORBIDDEN_LEGACY_AUTHORITY_KEYS: &[&str] = &[
    "grants",
    "grant",
    "capability_grants",
    "granted_capabilities",
    "approved_capabilities",
    "approved_grants",
    "host_grants",
    "trust_roots",
    "trusted_roots",
    "auto_approve",
    "allow_untrusted",
    "skip_verification",
];

pub(super) fn scan_json_for_privilege_escalation(
    value: &serde_json::Value,
    source_label: &str,
) -> Result<(), StoreError> {
    match value {
        serde_json::Value::Object(map) => {
            for (key, nested) in map {
                let lower_key = key.to_ascii_lowercase();
                if lower_key == "trust_class" || lower_key == "trustclass" {
                    let raw_tc = nested.as_str().unwrap_or("").trim().to_ascii_lowercase();
                    if raw_tc == "trusted_static" || raw_tc == "trustedstatic" {
                        return Err(StoreError::UnsupportedTrustClass {
                            trust_class: TrustClass::TrustedStatic,
                            reason: format!(
                                "legacy plugin manifest '{source_label}' attempted forbidden 'trusted_static' TCB escalation"
                            ),
                        });
                    }
                    if raw_tc == "privileged_service" || raw_tc == "privilegedservice" {
                        return Err(StoreError::UnsupportedTrustClass {
                            trust_class: TrustClass::PrivilegedService,
                            reason: format!(
                                "legacy plugin manifest '{source_label}' attempted forbidden 'privileged_service' escalation"
                            ),
                        });
                    }
                    return Err(StoreError::MarketplaceQuarantineViolation {
                        plugin: source_label.to_owned(),
                        reason: format!(
                            "legacy plugin manifest '{source_label}' cannot self-assign trust_class"
                        ),
                    });
                }

                if lower_key == "transport" {
                    if let Some(t_str) = nested.as_str() {
                        if t_str.trim().eq_ignore_ascii_case("static_rust") {
                            return Err(StoreError::UnsupportedTransport {
                                transport: ModuleTransport::StaticRust,
                                reason: format!(
                                    "legacy plugin manifest '{source_label}' cannot claim static_rust transport"
                                ),
                            });
                        }
                    }
                }

                if FORBIDDEN_LEGACY_AUTHORITY_KEYS
                    .iter()
                    .any(|&bad| bad == lower_key)
                {
                    return Err(StoreError::UntrustedLockfileCannotGrantAuthority {
                        field: format!("{source_label}:{key}"),
                    });
                }

                scan_json_for_privilege_escalation(nested, source_label)?;
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                scan_json_for_privilege_escalation(item, source_label)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn inspect_embedded_oms_toml_for_escalation(
    raw_toml_bytes: &[u8],
) -> Result<(), StoreError> {
    let text = std::str::from_utf8(raw_toml_bytes).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!(
            "embedded oms-module.toml is not UTF-8: {error}"
        ))
    })?;
    let val: toml::Value = toml::from_str(text).map_err(|error| {
        StoreError::MarketplaceManifestInvalid(format!("invalid embedded oms-module.toml: {error}"))
    })?;
    if let Some(tc) = val.get("trust_class").and_then(|value| value.as_str()) {
        if tc.trim().eq_ignore_ascii_case("trusted_static") {
            return Err(StoreError::UnsupportedTrustClass {
                trust_class: TrustClass::TrustedStatic,
                reason:
                    "legacy plugin embedded oms-module.toml attempted 'trusted_static' escalation"
                        .to_owned(),
            });
        }
        if tc.trim().eq_ignore_ascii_case("privileged_service") {
            return Err(StoreError::UnsupportedTrustClass {
                trust_class: TrustClass::PrivilegedService,
                reason: "legacy plugin embedded oms-module.toml attempted 'privileged_service' escalation"
                    .to_owned(),
            });
        }
    }
    Ok(())
}
