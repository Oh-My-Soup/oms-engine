//! Tag that tells provider accounts apart without revealing a credential (RFC-0001 §4.4 Slot 1).

use oms_contracts::ContentDigest;

const ACCOUNT_TAG_DOMAIN: &[u8] = b"oms-account-tag-v1\0";
const ACCOUNT_TAG_HEX_LEN: usize = 16;

/// One-way tag for the account that `credential` belongs to: 16 hexadecimal characters.
///
/// Two credentials get different tags, so replay state is not carried from one account to
/// another. Use it for long-lived API keys. A token that is replaced during normal use would
/// change the tag, so take a stable account name (a project, a profile) for those.
pub fn account_tag(credential: &str) -> String {
    let mut input = Vec::with_capacity(ACCOUNT_TAG_DOMAIN.len() + credential.len());
    input.extend_from_slice(ACCOUNT_TAG_DOMAIN);
    input.extend_from_slice(credential.as_bytes());
    ContentDigest::sha256_of(&input)
        .as_hex()
        .chars()
        .take(ACCOUNT_TAG_HEX_LEN)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tag_is_stable_differs_by_key_and_is_not_the_plain_digest() {
        let tag = account_tag("sk-account-a");
        assert_eq!(tag.len(), ACCOUNT_TAG_HEX_LEN);
        assert_eq!(tag, account_tag("sk-account-a"));
        assert_ne!(tag, account_tag("sk-account-b"));
        assert!(
            !ContentDigest::sha256_of(b"sk-account-a")
                .as_hex()
                .starts_with(&tag)
        );
    }
}
