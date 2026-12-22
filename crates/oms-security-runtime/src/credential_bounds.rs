//! Limits on the use of a brokered credential besides its origins and paths (RFC-0001 §4.3).

use oms_contracts::{CredentialScope, RedirectPolicy, SecretHandleId};
use oms_sdk::{Clock as _, SdkError, SystemClock};

use crate::http_broker::parse_canonical_origin;

/// Who may use a credential, for which methods, how far redirects may go, and until when.
///
/// The default binds no scope and no method, has no expiry, and refuses every redirect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialBounds {
    /// Provider instance and account that the request must name. `None` accepts any request.
    pub scope: Option<CredentialScope>,
    /// HTTP methods in upper case. An empty list allows every method.
    pub allowed_methods: Vec<String>,
    /// Widest redirect policy that a request may ask for.
    pub max_redirect_policy: RedirectPolicy,
    /// The credential is refused from this time on.
    pub expires_at_unix_ms: Option<u64>,
}

impl CredentialBounds {
    /// Check one hop of a request. The caller does this again for every redirect, with the
    /// method that the redirect leads to.
    pub fn authorize(
        &self,
        handle: &SecretHandleId,
        scope: Option<&CredentialScope>,
        method: &str,
        redirect_policy: &RedirectPolicy,
    ) -> Result<(), SdkError> {
        if let Some(bound) = &self.scope {
            if scope != Some(bound) {
                return Err(SdkError::CapabilityDenied(format!(
                    "secret handle '{handle}' is bound to another provider instance or account"
                )));
            }
        }
        if !self.allowed_methods.is_empty()
            && !self.allowed_methods.iter().any(|allowed| allowed == method)
        {
            return Err(SdkError::CapabilityDenied(format!(
                "secret handle '{handle}' is not authorized for method '{method}'"
            )));
        }
        if !redirect_policy_within(redirect_policy, &self.max_redirect_policy) {
            return Err(SdkError::CapabilityDenied(format!(
                "secret handle '{handle}' does not allow the requested redirect policy"
            )));
        }
        if self
            .expires_at_unix_ms
            .is_some_and(|expires_at| SystemClock.now_unix_ms() >= expires_at)
        {
            return Err(SdkError::CapabilityDenied(format!(
                "secret handle '{handle}' has expired"
            )));
        }
        Ok(())
    }

    /// Check whether `new` refuses a request that `self` allows.
    pub(crate) fn is_narrowed_by(&self, new: &Self) -> bool {
        let scope_narrowed = new.scope.is_some() && new.scope != self.scope;
        let methods_narrowed = !new.allowed_methods.is_empty()
            && (self.allowed_methods.is_empty()
                || self
                    .allowed_methods
                    .iter()
                    .any(|method| !new.allowed_methods.contains(method)));
        let expiry_narrowed = new
            .expires_at_unix_ms
            .is_some_and(|new_expiry| self.expires_at_unix_ms.is_none_or(|old| new_expiry < old));
        scope_narrowed
            || methods_narrowed
            || expiry_narrowed
            || !redirect_policy_within(&self.max_redirect_policy, &new.max_redirect_policy)
    }
}

/// Check whether every redirect that `requested` follows is also allowed by `maximum`.
///
/// Staying on one origin is part of any allow-list, because the origin already received the
/// credential.
fn redirect_policy_within(requested: &RedirectPolicy, maximum: &RedirectPolicy) -> bool {
    match (requested, maximum) {
        (RedirectPolicy::DenyAll, _)
        | (
            RedirectPolicy::SameOriginOnly,
            RedirectPolicy::SameOriginOnly | RedirectPolicy::AllowListedOrigins { .. },
        ) => true,
        (
            RedirectPolicy::AllowListedOrigins { origins },
            RedirectPolicy::AllowListedOrigins { origins: allowed },
        ) => origins.iter().all(|origin| {
            parse_canonical_origin(origin).is_ok_and(|requested_origin| {
                allowed.iter().any(|allowed_origin| {
                    parse_canonical_origin(allowed_origin)
                        .is_ok_and(|canonical| canonical == requested_origin)
                })
            })
        }),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use oms_contracts::ProviderAccountAffinity;

    use super::*;

    fn scope(provider_instance: &str, account: &str) -> CredentialScope {
        CredentialScope {
            provider_instance: provider_instance.to_owned(),
            account: ProviderAccountAffinity::new(account).unwrap(),
        }
    }

    fn allow(origins: &[&str]) -> RedirectPolicy {
        RedirectPolicy::AllowListedOrigins {
            origins: origins.iter().map(|&origin| origin.to_owned()).collect(),
        }
    }

    #[test]
    fn redirect_policies_are_compared_by_the_redirects_they_follow() {
        let one = allow(&["https://a.example"]);
        let two = allow(&["https://a.example:443/", "https://b.example"]);
        for (requested, maximum, expected) in [
            (&RedirectPolicy::DenyAll, &RedirectPolicy::DenyAll, true),
            (
                &RedirectPolicy::SameOriginOnly,
                &RedirectPolicy::DenyAll,
                false,
            ),
            (&RedirectPolicy::SameOriginOnly, &one, true),
            (&one, &RedirectPolicy::SameOriginOnly, false),
            (&one, &two, true),
            (&two, &one, false),
        ] {
            assert_eq!(
                redirect_policy_within(requested, maximum),
                expected,
                "{requested:?} within {maximum:?}"
            );
        }
    }

    #[test]
    fn narrowing_is_detected_in_every_dimension() {
        let old = CredentialBounds {
            scope: Some(scope("oms/provider-a", "one")),
            allowed_methods: vec!["GET".to_owned(), "POST".to_owned()],
            max_redirect_policy: RedirectPolicy::SameOriginOnly,
            expires_at_unix_ms: Some(1_000),
        };
        assert!(!old.is_narrowed_by(&old));
        assert!(!old.is_narrowed_by(&CredentialBounds {
            max_redirect_policy: RedirectPolicy::SameOriginOnly,
            ..CredentialBounds::default()
        }));
        for narrower in [
            CredentialBounds {
                scope: Some(scope("oms/provider-a", "two")),
                ..old.clone()
            },
            CredentialBounds {
                allowed_methods: vec!["POST".to_owned()],
                ..old.clone()
            },
            CredentialBounds {
                max_redirect_policy: RedirectPolicy::DenyAll,
                ..old.clone()
            },
            CredentialBounds {
                expires_at_unix_ms: Some(999),
                ..old.clone()
            },
        ] {
            assert!(old.is_narrowed_by(&narrower), "{narrower:?}");
        }
    }
}
