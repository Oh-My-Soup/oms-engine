//! Canonical form of origins, and the rules for path prefixes.

use oms_sdk::SdkError;
use url::Url;

/// Extract and validate the canonical `scheme://host:port` origin of a parsed HTTP(S) [`Url`].
///
/// Rejects non-HTTP(S) schemes and any embedded userinfo (`user:pass@host`).
pub fn canonical_origin(url: &Url) -> Result<String, SdkError> {
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(SdkError::CapabilityDenied(format!(
                "unsupported URL scheme '{other}'; only http and https are permitted"
            )));
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(SdkError::CapabilityDenied(
            "embedded URL userinfo (user:pass@host) is forbidden".to_owned(),
        ));
    }

    let host = url
        .host_str()
        .ok_or_else(|| SdkError::InvalidArgument("URL is missing a host".to_owned()))?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| SdkError::InvalidArgument("URL is missing a resolvable port".to_owned()))?;

    Ok(format!("{}://{}:{}", url.scheme(), host, port))
}

/// Parse and canonicalize an origin string into exact `scheme://host:port` form.
///
/// Rejects non-HTTP(S) schemes, embedded userinfo, non-root paths, queries, and fragments.
pub fn parse_canonical_origin(raw: &str) -> Result<String, SdkError> {
    let url = Url::parse(raw)
        .map_err(|err| SdkError::InvalidArgument(format!("invalid origin '{raw}': {err}")))?;
    let origin = canonical_origin(&url)?;
    if (url.path() != "" && url.path() != "/") || url.query().is_some() || url.fragment().is_some()
    {
        return Err(SdkError::InvalidArgument(format!(
            "origin '{raw}' must not include a path, query, or fragment"
        )));
    }
    Ok(origin)
}

pub(super) fn validate_path_prefixes(prefixes: &[String]) -> Result<(), SdkError> {
    for prefix in prefixes {
        if !prefix.starts_with('/') {
            return Err(SdkError::InvalidArgument(format!(
                "allowed path prefix '{prefix}' must start with '/'"
            )));
        }
    }
    Ok(())
}

fn contains_encoded_path_traversal(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c")
}

/// Check whether a URL path is inside one of `allowed_prefixes`. An empty list allows every path.
///
/// A prefix matches whole segments: `/v1` allows `/v1` and `/v1/chat`, but not `/v10`. A prefix
/// that does not start with `/` matches nothing. If the list is not empty, a path with a `..`
/// segment or a percent-encoded `.`, `/` or `\` must equal an entry, because a server can decode
/// it to a path outside the prefix.
pub fn path_matches_prefixes(path: &str, allowed_prefixes: &[String]) -> bool {
    if allowed_prefixes.is_empty() {
        return true;
    }
    if path.starts_with('/') && allowed_prefixes.iter().any(|allowed| allowed == path) {
        return true;
    }
    if contains_encoded_path_traversal(path) || path.split('/').any(|seg| seg == "..") {
        return false;
    }

    allowed_prefixes.iter().any(|prefix| {
        if !prefix.starts_with('/') {
            return false;
        }
        if prefix == "/" || prefix.ends_with('/') {
            path.starts_with(prefix.as_str())
        } else {
            path.starts_with(prefix.as_str()) && path.as_bytes().get(prefix.len()) == Some(&b'/')
        }
    })
}
