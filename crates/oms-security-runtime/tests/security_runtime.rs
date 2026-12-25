//! Comprehensive integration and adversarial security test suite for `oms-security-runtime`
//! covering RFC-0001 Scenarios 7, 10, 15 and requirements R7, R13, R19, B3, B5.

#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use oms_contracts::{
    CapabilityEpoch, CredentialScope, HttpBrokerRequest, LeaseEpoch, PolicyEpoch,
    ProviderAccountAffinity, RedirectPolicy, RelativeResourcePath, ResourceHandleId,
    SecretHandleId,
};
use oms_platform_fs_safe::{ConfinedRoot, FsSafeError};
use oms_sdk::{
    HostCapProxy, HostFsListRequest, HostFsReadRequest, HostFsRemoveRequest, HostFsRenameRequest,
    HostFsWriteRequest, HttpCredentialBroker, SdkError,
};
use oms_security_runtime::{
    BrokerSecretEntry, BrokeredRoot, ConfinedFsCapBroker, DEFAULT_MAX_PATTERN_BYTES,
    DEFAULT_MAX_WRITE_BYTES, LiveEpochFence, LiveEpochs, ProtectedSecret, RedactorError,
    ScopedHttpCredentialBroker, StreamingLiteralRedactor, canonical_origin, parse_canonical_origin,
    path_matches_prefixes, redact_whole,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

// ============================================================================
// Helpers
// ============================================================================

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Verify all three R7/B5 properties (Prefix Safety, Bounded-Delay Progress, EOF Equivalence)
/// for a given secret set, input, and explicit chunk partition.
fn assert_streaming_properties(
    secrets: &[ProtectedSecret],
    max_pattern_bytes: usize,
    input: &[u8],
    chunk_sizes: &[usize],
) {
    let expected = redact_whole(secrets, input).expect("redact_whole must succeed");
    let mut redactor = StreamingLiteralRedactor::new(secrets.to_vec(), max_pattern_bytes)
        .expect("StreamingLiteralRedactor::new must succeed");

    let expected_holdback = secrets
        .iter()
        .map(|secret| secret.literal.len())
        .max()
        .map_or(0, |longest| longest - 1);
    assert_eq!(redactor.max_holdback_bytes(), expected_holdback);
    assert!(redactor.max_holdback_bytes() <= max_pattern_bytes.saturating_sub(1));

    let mut emitted = Vec::new();
    let mut offset = 0usize;
    let mut chunk_idx = 0usize;

    while offset < input.len() {
        let size = chunk_sizes[chunk_idx % chunk_sizes.len()];
        chunk_idx += 1;
        let end = (offset + size).min(input.len());
        let chunk = &input[offset..end];
        offset = end;

        let out = redactor.push_chunk(chunk);
        emitted.extend_from_slice(&out);

        // Property 2: Bounded-Delay Progress
        assert!(
            redactor.buffered_len() <= redactor.max_holdback_bytes(),
            "buffered_len {} exceeded max_holdback_bytes {} at offset {offset}",
            redactor.buffered_len(),
            redactor.max_holdback_bytes()
        );

        // Property 1: Prefix Safety (emitted bytes NEVER require revision under any future suffix)
        assert!(
            expected.starts_with(&emitted),
            "prefix safety violated at offset {offset}: emitted {:?} is not a prefix of expected {:?}",
            String::from_utf8_lossy(&emitted),
            String::from_utf8_lossy(&expected)
        );
    }

    let tail = redactor.finish();
    emitted.extend_from_slice(&tail);

    // Property 3: Exact byte-for-byte EOF Equivalence
    assert_eq!(
        emitted, expected,
        "EOF equivalence failed for chunk_sizes={chunk_sizes:?}"
    );

    // Verify no secret literal appears anywhere in the redacted output (for secrets whose
    // literals are not themselves substrings of any replacement).
    for secret in secrets {
        let literal_in_any_replacement = secrets
            .iter()
            .any(|other| contains_subslice(&other.replacement, &secret.literal));
        if !literal_in_any_replacement {
            assert!(
                !contains_subslice(&emitted, &secret.literal),
                "unredacted secret '{}' leaked in output",
                secret.id
            );
        }
    }
}

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct MockHttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl MockHttpResponse {
    fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("content-type".to_owned(), "text/plain".to_owned())],
            body: body.into(),
        }
    }

    fn redirect(status: u16, location: impl Into<String>) -> Self {
        Self {
            status,
            reason: match status {
                301 => "Moved Permanently",
                302 => "Found",
                303 => "See Other",
                307 => "Temporary Redirect",
                308 => "Permanent Redirect",
                _ => "Redirect",
            },
            headers: vec![("location".to_owned(), location.into())],
            body: Vec::new(),
        }
    }
}

struct MockHttpServer {
    origin: String,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockHttpServer {
    async fn start<F>(handler: F) -> Self
    where
        F: Fn(&RecordedHttpRequest) -> MockHttpResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback TcpListener");
        let addr = listener.local_addr().expect("local_addr");
        let origin = format!("http://{addr}");
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));

        let hits_bg = Arc::clone(&hits);
        let reqs_bg = Arc::clone(&requests);
        let handler = Arc::new(handler);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let hits_conn = Arc::clone(&hits_bg);
                let reqs_conn = Arc::clone(&reqs_bg);
                let handler_conn = Arc::clone(&handler);

                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = socket.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        raw.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };

                    let header_text = String::from_utf8_lossy(&raw[..header_end]);
                    let mut lines = header_text.split("\r\n");
                    let request_line = lines.next().unwrap_or_default();
                    let mut parts = request_line.split_whitespace();
                    let method = parts.next().unwrap_or_default().to_owned();
                    let path = parts.next().unwrap_or_default().to_owned();

                    let mut headers = BTreeMap::new();
                    let mut content_length = 0usize;
                    for line in lines {
                        if line.is_empty() {
                            continue;
                        }
                        if let Some((name, value)) = line.split_once(':') {
                            let key = name.trim().to_ascii_lowercase();
                            let val = value.trim().to_owned();
                            if key == "content-length" {
                                content_length = val.parse().unwrap_or(0);
                            }
                            headers.insert(key, val);
                        }
                    }

                    let mut body = raw[header_end..].to_vec();
                    while body.len() < content_length {
                        let Ok(n) = socket.read(&mut tmp).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_length);

                    let recorded = RecordedHttpRequest {
                        method,
                        path,
                        headers,
                        body,
                    };
                    hits_conn.fetch_add(1, Ordering::SeqCst);
                    reqs_conn.lock().unwrap().push(recorded.clone());

                    let resp = handler_conn(&recorded);
                    let mut wire = format!(
                        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        resp.status,
                        resp.reason,
                        resp.body.len()
                    );
                    for (name, value) in resp.headers {
                        wire.push_str(&name);
                        wire.push_str(": ");
                        wire.push_str(&value);
                        wire.push_str("\r\n");
                    }
                    wire.push_str("\r\n");

                    let _ = socket.write_all(wire.as_bytes()).await;
                    let _ = socket.write_all(&resp.body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        Self {
            origin,
            hits,
            requests,
            _task: task,
        }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.origin, path)
    }

    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn recorded_requests(&self) -> Vec<RecordedHttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

fn base_http_request(
    url: String,
    secret_handle: Option<SecretHandleId>,
    redirect_policy: RedirectPolicy,
    epochs: LiveEpochs,
) -> HttpBrokerRequest {
    HttpBrokerRequest {
        method: "GET".to_owned(),
        url,
        headers: BTreeMap::new(),
        body: Vec::new(),
        secret_handle,
        credential_header: Some("authorization".to_owned()),
        credential_prefix: Some("Bearer ".to_owned()),
        credential_scope: None,
        redirect_policy,
        timeout_ms: 5_000,
        lease_epoch: epochs.lease_epoch,
        policy_epoch: epochs.policy_epoch,
        capability_epoch: epochs.capability_epoch,
    }
}

// ============================================================================
// Scenario 15 / R7 / B5: Bounded-Literal Streaming Secret Redactor Tests
// ============================================================================

#[test]
fn scenario_15_debug_never_prints_secret_literal_or_buffer() {
    let secret = ProtectedSecret::new(
        "openai_key",
        b"sk-proj-ULTRA-SECRET-DO-NOT-PRINT-987654".to_vec(),
        b"[REDACTED]".to_vec(),
    );
    let debug_secret = format!("{secret:?}");
    assert!(!debug_secret.contains("ULTRA-SECRET"));
    assert!(!debug_secret.contains("sk-proj-"));
    assert!(debug_secret.contains("openai_key"));
    assert!(debug_secret.contains("<REDACTED>"));

    let mut redactor =
        StreamingLiteralRedactor::with_default_limit(vec![secret]).expect("valid redactor");
    // Hold a partial prefix of the secret inside the internal buffer.
    let emitted = redactor.push_chunk(b"sk-proj-ULTRA-SEC");
    assert_eq!(emitted, [] as [u8; 0]);
    assert!(redactor.buffered_len() > 0);

    let debug_redactor = format!("{redactor:?}");
    assert!(!debug_redactor.contains("ULTRA-SEC"));
    assert!(!debug_redactor.contains("sk-proj-"));
    assert!(debug_redactor.contains("<REDACTED>"));
}

#[test]
fn scenario_15_redactor_rejects_empty_and_oversized_patterns() {
    let empty = ProtectedSecret::new("empty", b"".to_vec(), b"[X]".to_vec());
    assert_eq!(
        redact_whole(std::slice::from_ref(&empty), b"abc"),
        Err(RedactorError::EmptyLiteral {
            secret_id: "empty".to_owned()
        })
    );
    assert_eq!(
        StreamingLiteralRedactor::new(vec![empty], DEFAULT_MAX_PATTERN_BYTES).unwrap_err(),
        RedactorError::EmptyLiteral {
            secret_id: "empty".to_owned()
        }
    );

    let long = ProtectedSecret::new("too_long", vec![b'A'; 17], b"[X]".to_vec());
    assert_eq!(
        StreamingLiteralRedactor::new(vec![long], 16).unwrap_err(),
        RedactorError::PatternTooLong {
            secret_id: "too_long".to_owned(),
            len: 17,
            max_pattern_bytes: 16,
        }
    );

    // Exact boundary length == max_pattern_bytes is accepted.
    let exact = ProtectedSecret::new("exact", vec![b'B'; 16], b"[EXACT]".to_vec());
    let redactor = StreamingLiteralRedactor::new(vec![exact], 16).expect("exact limit accepted");
    assert_eq!(redactor.max_holdback_bytes(), 15);
    assert_eq!(redactor.max_pattern_bytes(), 16);

    // Empty secret set has zero holdback and passes through immediately.
    let mut noop = StreamingLiteralRedactor::new(vec![], 0).expect("empty set allowed");
    assert_eq!(noop.max_holdback_bytes(), 0);
    assert_eq!(noop.push_chunk(b"hello world"), b"hello world");
    assert_eq!(noop.buffered_len(), 0);
    assert_eq!(noop.finish(), [] as [u8; 0]);
}

#[test]
fn scenario_15_single_secret_arbitrary_chunk_splits() {
    let secrets = vec![ProtectedSecret::new(
        "api_token",
        b"sk-live-0123456789abcdef".to_vec(),
        b"[REDACTED:api_token]".to_vec(),
    )];

    let input = concat!(
        "sk-live-0123456789abcdef",
        " prefix sk-live-0123456789abcdeX near-miss ",
        "middle sk-live-0123456789abcdefsk-live-0123456789abcdef back-to-back ",
        "tail sk-live-0123456789abcdef"
    )
    .as_bytes();

    let whole = redact_whole(&secrets, input).unwrap();
    assert!(!contains_subslice(&whole, b"sk-live-0123456789abcdef"));
    assert!(contains_subslice(&whole, b"sk-live-0123456789abcdeX"));
    assert_eq!(
        whole
            .windows(b"[REDACTED:api_token]".len())
            .filter(|w| *w == b"[REDACTED:api_token]")
            .count(),
        4
    );

    // Test 1-byte, 2-byte, 3-byte, prime-sized, and pseudo-random chunk partitions (with 0-len chunks).
    for pattern in [
        vec![1],
        vec![2],
        vec![3],
        vec![5],
        vec![7],
        vec![11],
        vec![13],
        vec![17],
        vec![23],
        vec![24],
        vec![25],
        vec![0, 1, 0, 2, 3, 1, 7, 0, 4, 11],
        vec![19, 1, 1, 2, 13, 3, 5, 2, 1],
    ] {
        assert_streaming_properties(&secrets, DEFAULT_MAX_PATTERN_BYTES, input, &pattern);
    }
}

#[test]
fn scenario_15_overlapping_shared_prefix_and_tiebreak_exhaustive() {
    // Deliberately adversarial overlapping set:
    // - shared prefixes ("ab", "abcd", "abcde")
    // - overlapping suffixes ("bc", "bcde", "cde")
    // - duplicate literal ("abcd" at index 1 and index 6 — index 1 MUST win!)
    let secrets = vec![
        ProtectedSecret::new("s0_ab", b"ab".to_vec(), b"[AB]".to_vec()),
        ProtectedSecret::new("s1_abcd_first", b"abcd".to_vec(), b"[ABCD_1]".to_vec()),
        ProtectedSecret::new("s2_abcde", b"abcde".to_vec(), b"[ABCDE]".to_vec()),
        ProtectedSecret::new("s3_bc", b"bc".to_vec(), b"[BC]".to_vec()),
        ProtectedSecret::new("s4_bcde", b"bcde".to_vec(), b"[BCDE]".to_vec()),
        ProtectedSecret::new("s5_cde", b"cde".to_vec(), b"[CDE]".to_vec()),
        ProtectedSecret::new("s6_abcd_dup", b"abcd".to_vec(), b"[ABCD_DUP]".to_vec()),
        ProtectedSecret::new("s7_xbc", b"xbc".to_vec(), b"[XBC]".to_vec()),
    ];

    let corpus: &[&[u8]] = &[
        b"",
        b"a",
        b"ab",
        b"abc",
        b"abcd",
        b"abcde",
        b"abcdef",
        b"abcdX",
        b"abcX",
        b"abX",
        b"aabbcdeabcdabcabxbcde",
        b"xabcdeabcabcdabcbcab",
        b"abcdeabcdeabcdabcdabcabcababbcdebcdecde",
    ];

    for &input in corpus {
        for pattern in [
            vec![1],
            vec![2],
            vec![3],
            vec![4],
            vec![5],
            vec![7],
            vec![1, 2, 3, 1, 0, 4],
        ] {
            assert_streaming_properties(&secrets, 16, input, &pattern);
        }

        // Exhaustive all 2-chunk splits (0..=len).
        for split in 0..=input.len() {
            let expected = redact_whole(&secrets, input).unwrap();
            let mut redactor = StreamingLiteralRedactor::new(secrets.clone(), 16).unwrap();
            let mut out = redactor.push_chunk(&input[..split]);
            assert!(redactor.buffered_len() <= redactor.max_holdback_bytes());
            assert!(expected.starts_with(&out));
            out.extend_from_slice(&redactor.push_chunk(&input[split..]));
            assert!(redactor.buffered_len() <= redactor.max_holdback_bytes());
            assert!(expected.starts_with(&out));
            out.extend_from_slice(&redactor.finish());
            assert_eq!(out, expected);
        }
    }

    // Verify exact longest-match & earliest-index tiebreak semantics directly.
    assert_eq!(redact_whole(&secrets, b"abcd").unwrap(), b"[ABCD_1]");
    assert_eq!(redact_whole(&secrets, b"abcde").unwrap(), b"[ABCDE]");
    assert_eq!(redact_whole(&secrets, b"abcX").unwrap(), b"[AB]cX");
    assert_eq!(redact_whole(&secrets, b"abcdX").unwrap(), b"[ABCD_1]X");

    // Verify earlier-position longer-prefix interaction ("abcde" vs "bc"):
    // If input is "abcdX", 'a' fails "abcde" -> emits 'a', then "bc" matches!
    let overlap_pair = vec![
        ProtectedSecret::new("long", b"abcde".to_vec(), b"[LONG]".to_vec()),
        ProtectedSecret::new("mid", b"bc".to_vec(), b"[MID]".to_vec()),
    ];
    assert_eq!(redact_whole(&overlap_pair, b"abcde").unwrap(), b"[LONG]");
    assert_eq!(redact_whole(&overlap_pair, b"abcdX").unwrap(), b"a[MID]dX");
    for &case in &[b"abcde".as_slice(), b"abcdX".as_slice(), b"abcd".as_slice()] {
        for chunk in [vec![1], vec![2], vec![3], vec![4]] {
            assert_streaming_properties(&overlap_pair, 16, case, &chunk);
        }
    }
}

#[test]
fn scenario_15_utf8_multibyte_and_binary_streams() {
    let secrets = vec![
        ProtectedSecret::new(
            "utf8_secret",
            "秘密🔑トークン-99".as_bytes().to_vec(),
            "[伏字]".as_bytes().to_vec(),
        ),
        ProtectedSecret::new(
            "ascii_in_utf8",
            b"tok_cafe_1234".to_vec(),
            b"[REDACTED]".to_vec(),
        ),
        ProtectedSecret::new(
            "binary_sig",
            vec![0x00, 0xFF, 0x10, 0xAB, 0xCD],
            vec![0x2A, 0x2A],
        ),
    ];

    let mut payload = "🚀 café 秘密🔑トークン-99 middle tok_cafe_1234 秘密🔑トー near-miss 🌍"
        .as_bytes()
        .to_vec();
    payload.extend_from_slice(&[0x01, 0x00, 0xFF, 0x10, 0xAB, 0xCD, 0xFE, 0x00, 0xFF]);

    // Splitting at 1, 2, 3, 5, 7 bytes splits right across multi-byte UTF-8 characters.
    for pattern in [
        vec![1],
        vec![2],
        vec![3],
        vec![5],
        vec![7],
        vec![11],
        vec![1, 3, 2, 5, 1, 7],
    ] {
        assert_streaming_properties(&secrets, DEFAULT_MAX_PATTERN_BYTES, &payload, &pattern);
    }

    // Single-byte secret has zero holdback.
    let single_byte = vec![ProtectedSecret::new("x", b"X".to_vec(), b"*".to_vec())];
    assert_streaming_properties(&single_byte, DEFAULT_MAX_PATTERN_BYTES, b"aXbXcX", &[1]);
    assert_streaming_properties(&single_byte, DEFAULT_MAX_PATTERN_BYTES, b"aXbXcX", &[2]);
}

#[test]
#[expect(
    clippy::cast_possible_truncation,
    reason = "sizes are reduced to at most 64 before the cast, and alphabet indices are random values reduced by the alphabet length after it"
)]
fn scenario_15_repeating_prefix_backtracking_and_randomized_property_suite() {
    // KMP-style repeating prefix backtracking ("aaab" against "aaaaaaaaaaab").
    let repeat_secrets = vec![
        ProtectedSecret::new("aaab", b"aaab".to_vec(), b"[AAAB]".to_vec()),
        ProtectedSecret::new("aab", b"aab".to_vec(), b"[AAB]".to_vec()),
        ProtectedSecret::new("aba", b"aba".to_vec(), b"[ABA]".to_vec()),
    ];
    let repeat_input = b"aaaaaaaaaaabaaababaabaa";
    for pattern in [vec![1], vec![2], vec![3], vec![4], vec![5], vec![1, 3, 2]] {
        assert_streaming_properties(&repeat_secrets, 16, repeat_input, &pattern);
    }

    // Deterministic LCG PRNG stress test: 100 random trials over small alphabet {a, b, c}
    // where overlaps, shared prefixes, and partial matches occur densely!
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_u64 = || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        state
    };

    let alphabet = *b"abc";
    for trial in 0..100 {
        let num_secrets = ((next_u64() % 6) + 1) as usize;
        let mut secrets = Vec::with_capacity(num_secrets);
        for s_idx in 0..num_secrets {
            let len = ((next_u64() % 7) + 1) as usize;
            let mut lit = Vec::with_capacity(len);
            for _ in 0..len {
                lit.push(alphabet[(next_u64() as usize) % alphabet.len()]);
            }
            secrets.push(ProtectedSecret::new(
                format!("t{trial}_s{s_idx}"),
                lit,
                format!("<R{s_idx}>").into_bytes(),
            ));
        }

        let input_len = ((next_u64() % 64) + 1) as usize;
        let mut input = Vec::with_capacity(input_len);
        for _ in 0..input_len {
            input.push(alphabet[(next_u64() as usize) % alphabet.len()]);
        }

        let chunk_count = ((next_u64() % 8) + 1) as usize;
        let mut chunks = Vec::with_capacity(chunk_count);
        for _ in 0..chunk_count {
            chunks.push(((next_u64() % 5) + 1) as usize);
        }

        assert_streaming_properties(&secrets, 16, &input, &[1]);
        assert_streaming_properties(&secrets, 16, &input, &chunks);
    }
}

// ============================================================================
// Live Epoch Fence Tests (R13, B3)
// ============================================================================

#[test]
fn live_epoch_fence_is_monotonic_and_shared_across_clones() {
    let fence = LiveEpochFence::initial();
    let clone = fence.clone();

    assert_eq!(fence.current(), LiveEpochs::initial());
    assert!(
        fence
            .validate(
                LeaseEpoch::new(1),
                PolicyEpoch::new(1),
                CapabilityEpoch::new(1)
            )
            .is_ok()
    );

    assert_eq!(fence.advance_lease(LeaseEpoch::new(4)), LeaseEpoch::new(4));
    // Attempted regression does not downgrade the live epoch.
    assert_eq!(clone.advance_lease(LeaseEpoch::new(2)), LeaseEpoch::new(4));
    assert_eq!(clone.current().lease_epoch, LeaseEpoch::new(4));

    // Stale lease rejected on shared clone.
    let err = clone
        .validate(
            LeaseEpoch::new(1),
            PolicyEpoch::new(1),
            CapabilityEpoch::new(1),
        )
        .unwrap_err();
    assert!(matches!(err, SdkError::StaleEpoch(_)));

    // Policy and capability mismatches rejected individually.
    fence.advance_policy(PolicyEpoch::new(2));
    assert!(matches!(
        clone.validate(
            LeaseEpoch::new(4),
            PolicyEpoch::new(1),
            CapabilityEpoch::new(1)
        ),
        Err(SdkError::StaleEpoch(_))
    ));

    fence.advance_capability(CapabilityEpoch::new(3));
    assert!(matches!(
        clone.validate(
            LeaseEpoch::new(4),
            PolicyEpoch::new(2),
            CapabilityEpoch::new(1)
        ),
        Err(SdkError::StaleEpoch(_))
    ));

    assert!(
        clone
            .validate(
                LeaseEpoch::new(4),
                PolicyEpoch::new(2),
                CapabilityEpoch::new(3)
            )
            .is_ok()
    );
}

// ============================================================================
// R19 / B5: Scoped HTTP Credential Broker Live Loopback Tests
// ============================================================================

#[tokio::test]
async fn http_broker_authorized_origin_injects_credential_and_rejects_evil_origin() {
    let secret_value = "sk-live-broker-secret-9f8e7d6c";
    let allowed_srv = MockHttpServer::start(|req| {
        if req.path == "/v1/responses" {
            MockHttpResponse::ok("authorized-ok")
        } else {
            MockHttpResponse::ok("other-ok")
        }
    })
    .await;

    let evil_srv = MockHttpServer::start(|_req| MockHttpResponse::ok("stolen")).await;

    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone()).expect("broker init");
    let handle = SecretHandleId::new("openai_api_key").unwrap();
    let entry = BrokerSecretEntry::new(
        handle.clone(),
        secret_value,
        vec![allowed_srv.origin.clone()],
        vec!["/v1/responses".to_owned()],
    )
    .expect("valid secret entry");

    // Custom Debug must never leak secret_value.
    let dbg = format!("{entry:?}");
    assert!(!dbg.contains(secret_value));
    assert!(dbg.contains("<REDACTED>"));

    broker.register_secret(entry).expect("register secret");

    // 1. Authorized origin + path receives exact injected Authorization: Bearer <secret>.
    let req = base_http_request(
        allowed_srv.url("/v1/responses"),
        Some(handle.clone()),
        RedirectPolicy::DenyAll,
        fence.current(),
    );
    let resp = broker.execute_http(req).await.expect("authorized request");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"authorized-ok");
    assert_eq!(resp.redirect_count, 0);
    assert_eq!(resp.final_url, allowed_srv.url("/v1/responses"));
    assert_eq!(allowed_srv.hit_count(), 1);

    let recorded = allowed_srv.recorded_requests();
    assert_eq!(
        recorded[0].headers.get("authorization").map(String::as_str),
        Some("Bearer sk-live-broker-secret-9f8e7d6c")
    );

    // 2. Unauthorized origin (evil_srv) fails closed with CapabilityDenied and 0 requests.
    let evil_req = base_http_request(
        evil_srv.url("/v1/responses"),
        Some(handle.clone()),
        RedirectPolicy::DenyAll,
        fence.current(),
    );
    let err = broker.execute_http(evil_req).await.unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(evil_srv.hit_count(), 0, "evil_srv must receive 0 requests");

    // 3. Disallowed path prefix (including prefix-confusion and encoded traversal) fails closed with 0 requests.
    for bad_path in [
        "/v1/responses_evil",
        "/v2/other",
        "/v1/responses/%2e%2e/admin",
    ] {
        let bad_req = base_http_request(
            allowed_srv.url(bad_path),
            Some(handle.clone()),
            RedirectPolicy::DenyAll,
            fence.current(),
        );
        let err = broker.execute_http(bad_req).await.unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "expected CapabilityDenied for path {bad_path}, got {err:?}"
        );
    }
    assert_eq!(
        allowed_srv.hit_count(),
        1,
        "disallowed paths must not hit allowed_srv"
    );
}

#[tokio::test]
async fn http_broker_connects_only_through_caller_pinned_dns_and_rejects_redirecting_pins() {
    let server = MockHttpServer::start(|_req| MockHttpResponse::ok("pinned-ok")).await;
    let server_url = url::Url::parse(&server.origin).unwrap();
    let port = server_url.port().unwrap();
    let pinned_addr = format!("127.0.0.1:{port}").parse().unwrap();
    let fake_origin = format!("http://rebind.invalid:{port}");
    let fake_url = format!("{fake_origin}/v1/pinned");

    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone()).unwrap();
    let handle = SecretHandleId::new("pinned-secret").unwrap();
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                "pinned-secret-value",
                vec![fake_origin],
                vec!["/v1/pinned".to_owned()],
            )
            .unwrap(),
        )
        .unwrap();

    let request = base_http_request(
        fake_url.clone(),
        Some(handle.clone()),
        RedirectPolicy::DenyAll,
        fence.current(),
    );
    let response = broker
        .execute_http_pinned(request, &[pinned_addr])
        .await
        .unwrap();
    assert_eq!(response.body, b"pinned-ok");
    assert_eq!(response.final_url, fake_url);
    assert_eq!(server.hit_count(), 1);

    let redirecting_request = base_http_request(
        format!("http://rebind.invalid:{port}/v1/pinned"),
        Some(handle),
        RedirectPolicy::SameOriginOnly,
        fence.current(),
    );
    let err = broker
        .execute_http_pinned(redirecting_request, &[pinned_addr])
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(server.hit_count(), 1);
}

#[tokio::test]
async fn http_broker_blocks_cross_origin_redirects_with_zero_evil_requests() {
    let evil_srv = MockHttpServer::start(|_req| MockHttpResponse::ok("exfiltrated")).await;
    let evil_target = evil_srv.url("/steal");
    let evil_proto_relative = format!(
        "//{}/steal",
        evil_srv
            .origin
            .strip_prefix("http://")
            .expect("http prefix")
    );

    let evil_target_clone = evil_target.clone();
    let evil_proto_clone = evil_proto_relative.clone();
    let allowed_srv = MockHttpServer::start(move |req| match req.path.as_str() {
        "/redirect-to-evil" => MockHttpResponse::redirect(302, evil_target_clone.clone()),
        "/redirect-proto-relative" => MockHttpResponse::redirect(302, evil_proto_clone.clone()),
        "/redirect-same-origin" => MockHttpResponse::redirect(302, "/v1/allowed/final"),
        "/redirect-disallowed-path" => MockHttpResponse::redirect(302, "/admin/private"),
        "/v1/allowed/final" => MockHttpResponse::ok("same-origin-redirect-ok"),
        "/admin/private" => MockHttpResponse::ok("should-not-be-reached"),
        _ => MockHttpResponse::ok("default"),
    })
    .await;

    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone()).expect("broker init");
    let handle = SecretHandleId::new("provider_secret").unwrap();
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                "top-secret-token-xyz",
                vec![allowed_srv.origin.clone()],
                vec![
                    "/redirect-to-evil".to_owned(),
                    "/redirect-proto-relative".to_owned(),
                    "/redirect-same-origin".to_owned(),
                    "/redirect-disallowed-path".to_owned(),
                    "/v1/allowed".to_owned(),
                ],
            )
            .unwrap()
            .with_max_redirect_policy(RedirectPolicy::AllowListedOrigins {
                origins: vec![allowed_srv.origin.clone(), evil_srv.origin.clone()],
            }),
        )
        .unwrap();

    // 1. 302 -> evil_srv under RedirectPolicy::DenyAll MUST fail closed with 0 hits to evil_srv.
    let err = broker
        .execute_http(base_http_request(
            allowed_srv.url("/redirect-to-evil"),
            Some(handle.clone()),
            RedirectPolicy::DenyAll,
            fence.current(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(evil_srv.hit_count(), 0);

    // 2. 302 -> evil_srv under RedirectPolicy::SameOriginOnly MUST fail closed with 0 hits to evil_srv.
    let err = broker
        .execute_http(base_http_request(
            allowed_srv.url("/redirect-to-evil"),
            Some(handle.clone()),
            RedirectPolicy::SameOriginOnly,
            fence.current(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(evil_srv.hit_count(), 0);

    // 2b. Protocol-relative redirect (//<evil>/steal) under SameOriginOnly MUST also fail closed with 0 hits!
    let err = broker
        .execute_http(base_http_request(
            allowed_srv.url("/redirect-proto-relative"),
            Some(handle.clone()),
            RedirectPolicy::SameOriginOnly,
            fence.current(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(evil_srv.hit_count(), 0);

    // 3. Caller trying to smuggle evil_srv via AllowListedOrigins STILL fails closed because
    //    evil_srv is NOT in the secret handle's allowed_origins!
    let err = broker
        .execute_http(base_http_request(
            allowed_srv.url("/redirect-to-evil"),
            Some(handle.clone()),
            RedirectPolicy::AllowListedOrigins {
                origins: vec![evil_srv.origin.clone()],
            },
            fence.current(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(evil_srv.hit_count(), 0);

    // 4. Same-origin redirect to a disallowed path prefix (/admin/private) fails closed!
    let err = broker
        .execute_http(base_http_request(
            allowed_srv.url("/redirect-disallowed-path"),
            Some(handle.clone()),
            RedirectPolicy::SameOriginOnly,
            fence.current(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert!(
        allowed_srv
            .recorded_requests()
            .iter()
            .all(|request| request.path != "/admin/private"),
        "/admin/private must never be fetched"
    );

    // 5. Same-origin redirect to an authorized path prefix (/v1/allowed/final) succeeds with credential.
    let resp = broker
        .execute_http(base_http_request(
            allowed_srv.url("/redirect-same-origin"),
            Some(handle),
            RedirectPolicy::SameOriginOnly,
            fence.current(),
        ))
        .await
        .expect("authorized same-origin redirect succeeds");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"same-origin-redirect-ok");
    assert_eq!(resp.redirect_count, 1);
    assert_eq!(resp.final_url, allowed_srv.url("/v1/allowed/final"));
    assert_eq!(evil_srv.hit_count(), 0);

    let final_req = allowed_srv
        .recorded_requests()
        .into_iter()
        .find(|request| request.path == "/v1/allowed/final")
        .expect("redirected request reached /v1/allowed/final");
    assert_eq!(
        final_req.headers.get("authorization").map(String::as_str),
        Some("Bearer top-secret-token-xyz")
    );
}

#[tokio::test]
async fn http_broker_allowlisted_cross_origin_redirect_and_hop_limit() {
    let secondary_srv = MockHttpServer::start(|req| {
        assert_eq!(req.method, "POST");
        assert_eq!(req.body, b"payload-307");
        MockHttpResponse::ok("secondary-ok")
    })
    .await;

    let sec_url = secondary_srv.url("/v1/target");
    let primary_srv = MockHttpServer::start(move |req| match req.path.as_str() {
        "/jump" => MockHttpResponse::redirect(307, sec_url.clone()),
        "/loop" => MockHttpResponse::redirect(302, "/loop"),
        _ => MockHttpResponse::ok("primary"),
    })
    .await;

    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone()).unwrap();
    let handle = SecretHandleId::new("dual_origin_secret").unwrap();
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                "dual-secret-123",
                vec![primary_srv.origin.clone(), secondary_srv.origin.clone()],
                vec![],
            )
            .unwrap()
            .with_max_redirect_policy(RedirectPolicy::AllowListedOrigins {
                origins: vec![primary_srv.origin.clone(), secondary_srv.origin.clone()],
            }),
        )
        .unwrap();

    // Fails when secondary is in secret allowed_origins but NOT in RedirectPolicy::AllowListedOrigins.
    let mut req_denied = base_http_request(
        primary_srv.url("/jump"),
        Some(handle.clone()),
        RedirectPolicy::AllowListedOrigins {
            origins: vec![primary_srv.origin.clone()],
        },
        fence.current(),
    );
    req_denied.method = "POST".to_owned();
    req_denied.body = b"payload-307".to_vec();
    let err = broker.execute_http(req_denied).await.unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(secondary_srv.hit_count(), 0);

    // Succeeds when secondary is in BOTH RedirectPolicy::AllowListedOrigins AND secret allowed_origins.
    let mut req_ok = base_http_request(
        primary_srv.url("/jump"),
        Some(handle.clone()),
        RedirectPolicy::AllowListedOrigins {
            origins: vec![secondary_srv.origin.clone()],
        },
        fence.current(),
    );
    req_ok.method = "POST".to_owned();
    req_ok.body = b"payload-307".to_vec();
    let resp = broker
        .execute_http(req_ok)
        .await
        .expect("allowlisted redirect succeeds");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"secondary-ok");
    assert_eq!(resp.redirect_count, 1);
    assert_eq!(secondary_srv.hit_count(), 1);
    assert_eq!(
        secondary_srv.recorded_requests()[0]
            .headers
            .get("authorization")
            .map(String::as_str),
        Some("Bearer dual-secret-123")
    );

    // Infinite redirect loop fails closed at max 3 hops.
    let err = broker
        .execute_http(base_http_request(
            primary_srv.url("/loop"),
            Some(handle),
            RedirectPolicy::SameOriginOnly,
            fence.current(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn http_broker_rejects_stale_epochs_header_smuggling_and_bad_urls_before_io() {
    let allowed_srv = MockHttpServer::start(|_req| MockHttpResponse::ok("ok")).await;
    let fence = LiveEpochFence::initial();
    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        "extra_secret",
        b"extra-secret-999".to_vec(),
        b"[SCRUBBED]".to_vec(),
    )])
    .unwrap();
    let broker = ScopedHttpCredentialBroker::new(fence.clone())
        .unwrap()
        .with_redactor(redactor)
        .unwrap();

    let handle = SecretHandleId::new("api_key").unwrap();
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                "super-secret-bearer-token",
                vec![allowed_srv.origin.clone()],
                vec![],
            )
            .unwrap(),
        )
        .unwrap();

    // 1. Stale lease_epoch rejected BEFORE any network I/O (0 hits).
    fence.advance_lease(LeaseEpoch::new(2));
    let stale_req = base_http_request(
        allowed_srv.url("/v1"),
        Some(handle.clone()),
        RedirectPolicy::DenyAll,
        LiveEpochs::initial(), // lease_epoch = 1 (stale!)
    );
    let err = broker.execute_http(stale_req).await.unwrap_err();
    assert!(matches!(err, SdkError::StaleEpoch(_)));
    assert_eq!(allowed_srv.hit_count(), 0);

    // 2. Caller-supplied Authorization, X-API-Key, custom credential header, or Host rejected!
    for (hdr_name, hdr_val) in [
        ("Authorization", "Bearer smuggled"),
        ("x-api-key", "smuggled"),
        ("X-Custom-Auth", "smuggled"),
        ("Host", "evil.example.com"),
    ] {
        let mut req = base_http_request(
            allowed_srv.url("/v1"),
            Some(handle.clone()),
            RedirectPolicy::DenyAll,
            fence.current(),
        );
        req.credential_header = Some("x-custom-auth".to_owned());
        req.headers.insert(hdr_name.to_owned(), hdr_val.to_owned());
        let err = broker.execute_http(req).await.unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "header {hdr_name} must be denied, got {err:?}"
        );
    }

    // 3. Non-HTTP(S) schemes and embedded userinfo rejected!
    let host_port = allowed_srv
        .origin
        .strip_prefix("http://")
        .expect("http prefix");
    for bad_url in [
        "file:///etc/passwd".to_owned(),
        "ftp://127.0.0.1/file".to_owned(),
        format!("http://user:pass@{host_port}/v1"),
    ] {
        let err = broker
            .execute_http(base_http_request(
                bad_url.clone(),
                Some(handle.clone()),
                RedirectPolicy::DenyAll,
                fence.current(),
            ))
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "URL {bad_url} must be denied, got {err:?}"
        );
    }

    assert_eq!(
        allowed_srv.hit_count(),
        0,
        "all pre-IO rejections must result in 0 network requests"
    );

    // 4. Diagnostic scrubbing strips both registered secrets and redactor secrets, including
    //    when a secret straddles the excerpt truncation boundary.
    let scrubbed = broker.scrub_diagnostic(
        "failed with token super-secret-bearer-token and extra-secret-999 in trace",
    );
    assert!(!scrubbed.contains("super-secret-bearer-token"));
    assert!(!scrubbed.contains("extra-secret-999"));
    assert!(scrubbed.contains("[REDACTED]"));
    assert!(scrubbed.contains("[SCRUBBED]"));

    let fake_error_resp = oms_contracts::HttpBrokerResponse {
        status: 500,
        headers: BTreeMap::new(),
        body: b"upstream error: super-secret-bearer-token leaked".to_vec(),
        final_url: allowed_srv.url("/v1"),
        redirect_count: 0,
    };
    let excerpt = broker.scrubbed_error_excerpt(&fake_error_resp, 24);
    assert!(!excerpt.contains("super-secret"));
    assert!(excerpt.starts_with("upstream error: [REDACTE"));

    // 5. Revoked secret handle fails closed with 0 hits.
    assert!(broker.revoke_secret(&handle));
    let err = broker
        .execute_http(base_http_request(
            allowed_srv.url("/v1"),
            Some(handle),
            RedirectPolicy::DenyAll,
            fence.current(),
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
    assert_eq!(allowed_srv.hit_count(), 0);

    // 6. Origin canonicalization checks.
    assert_eq!(
        parse_canonical_origin("HTTPS://API.OpenAI.com/").unwrap(),
        "https://api.openai.com:443"
    );
    assert_eq!(
        canonical_origin(&url::Url::parse("http://Example.ORG/v1/test").unwrap()).unwrap(),
        "http://example.org:80"
    );
    assert!(parse_canonical_origin("https://example.com/path").is_err());
}

// ============================================================================
// Scenarios 7 & 10: Confined Filesystem Capability Broker Tests
// ============================================================================

/// Creates `link` to a file. Returns `false` if this computer does not allow that.
#[cfg(unix)]
fn link_file(target: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).unwrap();
    true
}

/// Creates `link` to a directory. Returns `false` if this computer does not allow that.
#[cfg(unix)]
fn link_dir(target: &Path, link: &Path) -> bool {
    link_file(target, link)
}

/// Wine has no links.
#[cfg(windows)]
fn is_wine() -> bool {
    Path::new(r"C:\windows\system32\winecfg.exe").exists()
}

#[cfg(windows)]
fn link_file(target: &Path, link: &Path) -> bool {
    /// Only administrators and developer mode may create symlinks.
    const PRIVILEGE_NOT_HELD: i32 = 1314;
    if is_wine() {
        return false;
    }
    match std::os::windows::fs::symlink_file(target, link) {
        Ok(()) => true,
        Err(error) => {
            assert_eq!(error.raw_os_error(), Some(PRIVILEGE_NOT_HELD), "{error}");
            false
        }
    }
}

/// Creates a junction, which needs no privilege.
#[cfg(windows)]
fn link_dir(target: &Path, link: &Path) -> bool {
    if is_wine() {
        return false;
    }
    let made = std::process::Command::new("cmd")
        .args(["/d", "/c", "mklink", "/j"])
        .args([link, target])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    true
}

#[tokio::test]
async fn scenarios_7_and_10_fs_broker_confined_read_list_escape_symlink_and_stale_epoch() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root_path = temp.path();

    // Populate confined workspace.
    std::fs::write(root_path.join("hello.txt"), b"0123456789abcdef").unwrap();
    std::fs::create_dir(root_path.join("sub")).unwrap();
    std::fs::write(root_path.join("sub/nested.txt"), b"nested content").unwrap();
    std::fs::write(root_path.join("a.txt"), b"a").unwrap();
    std::fs::write(root_path.join("b.txt"), b"b").unwrap();
    std::fs::write(root_path.join("c.txt"), b"c").unwrap();

    // Plant links that lead out of the workspace!
    let outside = tempfile::tempdir().expect("tempdir");
    let outside_file = outside.path().join("hostname");
    std::fs::write(&outside_file, b"outside").unwrap();
    let has_file_link = link_file(&outside_file, &root_path.join("hostname_link"));
    let has_dir_link = link_dir(outside.path(), &root_path.join("etc_link"));

    let fence = LiveEpochFence::initial();
    let broker = ConfinedFsCapBroker::new(fence.clone());
    let workspace_handle = ResourceHandleId::new("workspace_root").unwrap();
    let brokered =
        BrokeredRoot::open(workspace_handle.clone(), root_path, 8, 3).expect("open confined root");
    broker.register_root(brokered);

    let epochs = fence.current();

    // 1. Authorized fs_read succeeds and clamps max_bytes to broker limit (8 bytes).
    let read_resp = broker
        .fs_read(HostFsReadRequest {
            root_handle: workspace_handle.clone(),
            relative_path: RelativeResourcePath::parse("hello.txt").unwrap(),
            offset: 0,
            max_bytes: 1024, // clamped to 8
            lease_epoch: epochs.lease_epoch,
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        })
        .await
        .expect("authorized fs_read");
    assert_eq!(read_resp.content, b"01234567");
    assert!(!read_resp.eof);
    assert_eq!(read_resp.total_size, 16);

    // 2. Authorized fs_read with non-zero offset reads remaining tail cleanly.
    let tail_resp = broker
        .fs_read(HostFsReadRequest {
            root_handle: workspace_handle.clone(),
            relative_path: RelativeResourcePath::parse("hello.txt").unwrap(),
            offset: 8,
            max_bytes: 1024, // clamped to 8, matches remaining 8 bytes -> eof = true
            lease_epoch: epochs.lease_epoch,
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        })
        .await
        .expect("authorized offset fs_read");
    assert_eq!(tail_resp.content, b"89abcdef");
    assert!(tail_resp.eof);
    assert_eq!(tail_resp.total_size, 16);

    // 3. Authorized nested read succeeds.
    let nested_resp = broker
        .fs_read(HostFsReadRequest {
            root_handle: workspace_handle.clone(),
            relative_path: RelativeResourcePath::parse("sub/nested.txt").unwrap(),
            offset: 0,
            max_bytes: 8,
            lease_epoch: epochs.lease_epoch,
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        })
        .await
        .expect("nested read");
    assert_eq!(nested_resp.content, b"nested c");
    assert!(!nested_resp.eof);

    // 4. Authorized fs_list succeeds and clamps max_entries to broker limit (3 entries).
    let list_resp = broker
        .fs_list(HostFsListRequest {
            root_handle: workspace_handle.clone(),
            relative_path: RelativeResourcePath::root(),
            max_entries: 100, // clamped to 3
            lease_epoch: epochs.lease_epoch,
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        })
        .await
        .expect("authorized fs_list");
    assert_eq!(list_resp.entries.len(), 3);
    assert!(list_resp.truncated);

    // 5. Scenario 7: Unknown root_handle fails closed with CapabilityDenied.
    let unknown_handle = ResourceHandleId::new("nonexistent_root").unwrap();
    let err = broker
        .fs_read(HostFsReadRequest {
            root_handle: unknown_handle.clone(),
            relative_path: RelativeResourcePath::parse("hello.txt").unwrap(),
            offset: 0,
            max_bytes: 64,
            lease_epoch: epochs.lease_epoch,
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));

    let err = broker
        .fs_list(HostFsListRequest {
            root_handle: unknown_handle,
            relative_path: RelativeResourcePath::root(),
            max_entries: 10,
            lease_epoch: epochs.lease_epoch,
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));

    // 6. Scenario 7: `../escape` rejected at BOTH contract deserialization/parse AND ConfinedRoot!
    assert!(RelativeResourcePath::parse("../escape").is_err());
    let forged_json = serde_json::json!({
        "root_handle": "workspace_root",
        "relative_path": "../escape",
        "offset": 0,
        "max_bytes": 64,
        "lease_epoch": 1,
        "policy_epoch": 1,
        "capability_epoch": 1,
    });
    assert!(serde_json::from_value::<HostFsReadRequest>(forged_json).is_err());

    let direct_root = ConfinedRoot::open(root_path).unwrap();
    assert!(matches!(
        direct_root.read_file_bounded("../escape", 64),
        Err(FsSafeError::PathTraversal { .. })
    ));

    // 7. Scenario 7: Links to a file and a directory outside fail closed!
    let read = |path: &str| {
        broker.fs_read(HostFsReadRequest {
            root_handle: workspace_handle.clone(),
            relative_path: RelativeResourcePath::parse(path).unwrap(),
            offset: 0,
            max_bytes: 64,
            lease_epoch: epochs.lease_epoch,
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        })
    };
    if has_file_link {
        let err = read("hostname_link").await.unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "link to a file outside must fail closed with CapabilityDenied, got {err:?}"
        );
    }
    if has_dir_link {
        let err = read("etc_link/hostname").await.unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "link to a directory outside must fail closed with CapabilityDenied, got {err:?}"
        );

        let err = broker
            .fs_list(HostFsListRequest {
                root_handle: workspace_handle.clone(),
                relative_path: RelativeResourcePath::parse("etc_link").unwrap(),
                max_entries: 10,
                lease_epoch: epochs.lease_epoch,
                policy_epoch: epochs.policy_epoch,
                capability_epoch: epochs.capability_epoch,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "fs_list across a linked directory must fail closed with CapabilityDenied, got {err:?}"
        );
    }

    // 8. Scenario 10: Stale lease_epoch rejected BEFORE touching filesystem!
    fence.advance_lease(LeaseEpoch::new(2));
    let err = broker
        .fs_read(HostFsReadRequest {
            root_handle: workspace_handle.clone(),
            relative_path: RelativeResourcePath::parse("hello.txt").unwrap(),
            offset: 0,
            max_bytes: 64,
            lease_epoch: LeaseEpoch::new(1), // stale!
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::StaleEpoch(_)));

    let err = broker
        .fs_list(HostFsListRequest {
            root_handle: workspace_handle.clone(),
            relative_path: RelativeResourcePath::root(),
            max_entries: 10,
            lease_epoch: LeaseEpoch::new(1), // stale!
            policy_epoch: epochs.policy_epoch,
            capability_epoch: epochs.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::StaleEpoch(_)));

    // Updated lease_epoch succeeds again.
    let updated = fence.current();
    assert!(
        broker
            .fs_read(HostFsReadRequest {
                root_handle: workspace_handle.clone(),
                relative_path: RelativeResourcePath::parse("hello.txt").unwrap(),
                offset: 0,
                max_bytes: 8,
                lease_epoch: updated.lease_epoch,
                policy_epoch: updated.policy_epoch,
                capability_epoch: updated.capability_epoch,
            })
            .await
            .is_ok()
    );

    // 9. Revoked root handle fails closed immediately.
    assert!(broker.revoke_root(&workspace_handle));
    assert!(!broker.has_root(&workspace_handle));
    let err = broker
        .fs_read(HostFsReadRequest {
            root_handle: workspace_handle,
            relative_path: RelativeResourcePath::parse("hello.txt").unwrap(),
            offset: 0,
            max_bytes: 8,
            lease_epoch: updated.lease_epoch,
            policy_epoch: updated.policy_epoch,
            capability_epoch: updated.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));
}

#[tokio::test]
async fn http_broker_rejects_smuggled_credential_and_caller_headers_and_mid_redirect_revocation() {
    // 1. Forbidden `credential_header` names (`host`, `cookie`, `content-length`,
    //    `transfer-encoding`, `connection`, `upgrade`, `te`) fail closed with 0 hits.
    let srv = MockHttpServer::start(|_req| MockHttpResponse::ok("ok")).await;
    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone()).expect("broker init");
    let handle = SecretHandleId::new("h2_secret").unwrap();
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                "super-secret-h2",
                vec![srv.origin.clone()],
                vec!["/v1".to_owned()],
            )
            .unwrap(),
        )
        .unwrap();

    for bad_cred_hdr in [
        "host",
        "Host",
        "cookie",
        "content-length",
        "transfer-encoding",
        "connection",
        "upgrade",
        "te",
    ] {
        let mut req = base_http_request(
            srv.url("/v1/data"),
            Some(handle.clone()),
            RedirectPolicy::DenyAll,
            fence.current(),
        );
        req.credential_header = Some(bad_cred_hdr.to_owned());
        let err = broker.execute_http(req).await.unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "credential_header={bad_cred_hdr:?} must fail closed with CapabilityDenied, got {err:?}"
        );
    }

    // 2. Caller-supplied `transfer-encoding` / `content-length` always rejected (even without secret),
    //    and caller-supplied `cookie` rejected when `secret_handle` is Some.
    for smuggle_hdr in ["transfer-encoding", "content-length"] {
        let mut req = base_http_request(
            srv.url("/v1/data"),
            None,
            RedirectPolicy::DenyAll,
            fence.current(),
        );
        req.headers
            .insert(smuggle_hdr.to_owned(), "chunked".to_owned());
        let err = broker.execute_http(req).await.unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "caller header {smuggle_hdr} must fail closed, got {err:?}"
        );
    }

    let mut cookie_req = base_http_request(
        srv.url("/v1/data"),
        Some(handle.clone()),
        RedirectPolicy::DenyAll,
        fence.current(),
    );
    cookie_req
        .headers
        .insert("Cookie".to_owned(), "session=hijack".to_owned());
    let err = broker.execute_http(cookie_req).await.unwrap_err();
    assert!(
        matches!(err, SdkError::CapabilityDenied(_)),
        "caller Cookie with secret_handle must fail closed, got {err:?}"
    );
    assert_eq!(srv.hit_count(), 0, "all rejected requests must send 0 hits");

    // 3. Narrowing an existing secret's scope via register_secret bumps capability_epoch!
    let cap_before_narrow = fence.current().capability_epoch;
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                "super-secret-h2",
                vec![srv.origin.clone()],
                vec!["/v1/sub".to_owned()],
            )
            .unwrap(),
        )
        .unwrap();
    assert!(
        fence.current().capability_epoch > cap_before_narrow,
        "narrowing secret scope in register_secret must bump capability_epoch"
    );

    // 4. Revoking a secret mid-redirect fails closed BEFORE hop 2 (0 hits on /hop2)!
    let hop2_hits = Arc::new(AtomicUsize::new(0));
    let hop2_hits_srv = Arc::clone(&hop2_hits);

    let fence2 = LiveEpochFence::initial();
    let broker2 = ScopedHttpCredentialBroker::new(fence2.clone()).expect("broker2 init");
    let redirect_handle = SecretHandleId::new("mid_redirect_secret").unwrap();
    let broker_for_srv = broker2.clone();
    let handle_for_srv = redirect_handle.clone();

    let redir_srv = MockHttpServer::start(move |req| match req.path.as_str() {
        "/hop1" => {
            // Revoke the secret deterministically during hop 1 BEFORE returning 302 -> /hop2!
            assert!(broker_for_srv.revoke_secret(&handle_for_srv));
            MockHttpResponse::redirect(302, "/hop2")
        }
        "/hop2" => {
            hop2_hits_srv.fetch_add(1, Ordering::SeqCst);
            MockHttpResponse::ok("should-never-reach-hop2")
        }
        _ => MockHttpResponse::ok("unexpected"),
    })
    .await;

    broker2
        .register_secret(
            BrokerSecretEntry::new(
                redirect_handle.clone(),
                "mid-redirect-token",
                vec![redir_srv.origin.clone()],
                vec!["/hop1".to_owned(), "/hop2".to_owned()],
            )
            .unwrap()
            .with_max_redirect_policy(RedirectPolicy::SameOriginOnly),
        )
        .unwrap();

    let cap_before_revoke = fence2.current().capability_epoch;
    let err = broker2
        .execute_http(base_http_request(
            redir_srv.url("/hop1"),
            Some(redirect_handle),
            RedirectPolicy::SameOriginOnly,
            fence2.current(),
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(err, SdkError::CapabilityDenied(_) | SdkError::StaleEpoch(_)),
        "mid-redirect secret revocation must fail closed, got {err:?}"
    );
    assert!(
        fence2.current().capability_epoch > cap_before_revoke,
        "revoke_secret must bump capability_epoch"
    );
    assert_eq!(
        hop2_hits.load(Ordering::SeqCst),
        0,
        "/hop2 must NEVER be contacted after mid-redirect secret revocation"
    );
}

fn credential_scope(provider_instance: &str, account: &str) -> CredentialScope {
    CredentialScope {
        provider_instance: provider_instance.to_owned(),
        account: ProviderAccountAffinity::new(account).unwrap(),
    }
}

#[tokio::test]
async fn secret_is_refused_before_the_first_hop_outside_its_scope_method_redirect_and_lifetime() {
    let srv = MockHttpServer::start(|_req| MockHttpResponse::ok("ok")).await;
    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone()).unwrap();
    let handle = SecretHandleId::new("bound_secret").unwrap();
    let scope = credential_scope("oms/provider-a", "account-1");
    let entry = BrokerSecretEntry::new(
        handle.clone(),
        "bound-secret-value",
        vec![srv.origin.clone()],
        vec!["/v1".to_owned()],
    )
    .unwrap()
    .with_credential_scope(scope.clone())
    .with_allowed_methods(["POST"])
    .with_expires_at_unix_ms(u64::MAX);
    broker.register_secret(entry.clone()).unwrap();

    let request = |edit: &dyn Fn(&mut HttpBrokerRequest)| {
        let mut req = base_http_request(
            srv.url("/v1/messages"),
            Some(handle.clone()),
            RedirectPolicy::DenyAll,
            fence.current(),
        );
        req.method = "POST".to_owned();
        req.credential_scope = Some(scope.clone());
        edit(&mut req);
        req
    };

    let refused: [&dyn Fn(&mut HttpBrokerRequest); 5] = [
        &|req| req.credential_scope = None,
        &|req| req.credential_scope = Some(credential_scope("oms/provider-b", "account-1")),
        &|req| req.credential_scope = Some(credential_scope("oms/provider-a", "account-2")),
        &|req| req.method = "GET".to_owned(),
        &|req| req.redirect_policy = RedirectPolicy::SameOriginOnly,
    ];
    for (index, edit) in refused.into_iter().enumerate() {
        let err = broker.execute_http(request(edit)).await.unwrap_err();
        assert!(
            matches!(err, SdkError::CapabilityDenied(_)),
            "case {index}: {err:?}"
        );
        assert!(!err.to_string().contains("bound-secret-value"));
        assert!(broker.execute_http_stream(request(edit)).await.is_err());
    }
    assert_eq!(srv.hit_count(), 0);

    // The matching request works.
    let resp = broker.execute_http(request(&|_| ())).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(srv.hit_count(), 1);

    // An expired secret is refused. Shortening the lifetime also raises the capability epoch.
    let before = fence.current().capability_epoch;
    broker
        .register_secret(entry.with_expires_at_unix_ms(1))
        .unwrap();
    assert!(fence.current().capability_epoch > before);
    let err = broker.execute_http(request(&|_| ())).await.unwrap_err();
    assert!(err.to_string().contains("has expired"), "{err}");
    assert_eq!(srv.hit_count(), 1);
}

#[tokio::test]
async fn redirect_that_changes_the_method_is_checked_against_the_allowed_methods() {
    let srv = MockHttpServer::start(|req| match req.path.as_str() {
        "/v1/see-other" => MockHttpResponse::redirect(303, "/v1/final"),
        "/v1/temporary" => MockHttpResponse::redirect(307, "/v1/final"),
        _ => MockHttpResponse::ok("final"),
    })
    .await;
    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone()).unwrap();
    let handle = SecretHandleId::new("post_only").unwrap();
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                "post-only-secret",
                vec![srv.origin.clone()],
                vec!["/v1".to_owned()],
            )
            .unwrap()
            .with_allowed_methods(["POST"])
            .with_max_redirect_policy(RedirectPolicy::SameOriginOnly),
        )
        .unwrap();
    let post = |path: &str| {
        let mut req = base_http_request(
            srv.url(path),
            Some(handle.clone()),
            RedirectPolicy::SameOriginOnly,
            fence.current(),
        );
        req.method = "POST".to_owned();
        req
    };

    let err = broker
        .execute_http(post("/v1/see-other"))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("not authorized for method 'GET'"),
        "{err}"
    );
    assert_eq!(srv.hit_count(), 1);

    let resp = broker.execute_http(post("/v1/temporary")).await.unwrap();
    assert_eq!(resp.body, b"final");
    assert_eq!(resp.redirect_count, 1);
}

/// The broker does not know such a credential, so it cannot check whether the other server may
/// have it.
#[tokio::test]
async fn a_redirect_to_another_origin_drops_credentials_that_the_caller_has_set() {
    let other = MockHttpServer::start(|_req| MockHttpResponse::ok("ok")).await;
    let other_url = other.url("/next");
    let first = MockHttpServer::start(move |req| match req.path.as_str() {
        "/start" => MockHttpResponse::redirect(307, "/same-origin"),
        _ => MockHttpResponse::redirect(307, other_url.as_str()),
    })
    .await;
    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone()).unwrap();
    let mut req = base_http_request(
        first.url("/start"),
        None,
        RedirectPolicy::AllowListedOrigins {
            origins: vec![first.origin.clone(), other.origin.clone()],
        },
        fence.current(),
    );
    let credentials = ["authorization", "x-amz-security-token", "cookie"];
    for name in credentials.into_iter().chain(["x-trace"]) {
        req.headers.insert(name.to_owned(), "value".to_owned());
    }
    broker.execute_http(req).await.unwrap();

    let sent_to = |server: &MockHttpServer| -> Vec<Vec<String>> {
        server
            .recorded_requests()
            .into_iter()
            .map(|request| {
                let names = request.headers.into_keys();
                names
                    .filter(|name| name == "x-trace" || credentials.contains(&name.as_str()))
                    .collect()
            })
            .collect()
    };
    let all = ["authorization", "cookie", "x-amz-security-token", "x-trace"];
    assert_eq!(sent_to(&first), [all, all]);
    assert_eq!(sent_to(&other), [["x-trace"]]);
}

#[tokio::test]
async fn dropping_the_stream_receiver_closes_the_connection_at_once() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nfirst")
            .await
            .unwrap();
        // The client sends nothing more, so this ends when it closes the connection.
        assert!(!matches!(socket.read(&mut request).await, Ok(1..)));
    });

    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone()).unwrap();
    let mut req = base_http_request(url, None, RedirectPolicy::DenyAll, fence.current());
    req.timeout_ms = 60_000;
    let mut stream = broker.execute_http_stream(req).await.unwrap();
    assert_eq!(stream.chunks.recv().await.unwrap().unwrap(), b"first");
    drop(stream);
    tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("the connection must not wait for the idle timeout")
        .unwrap();
}

/// What a server does after it has read a request.
#[derive(Clone, Copy, Debug)]
enum AfterRequest {
    Close,
    Stall,
    CloseInBody,
    StallInBody,
    SendTooMuch,
}

/// A server that reads one request of the broker, and URL of it.
async fn server_that_fails(after_request: AfterRequest) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        let answer: &[u8] = match after_request {
            AfterRequest::Close | AfterRequest::Stall => b"",
            AfterRequest::CloseInBody | AfterRequest::StallInBody => {
                b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nfirst"
            }
            AfterRequest::SendTooMuch => b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\ntoo large",
        };
        socket.write_all(answer).await.unwrap();
        if matches!(
            after_request,
            AfterRequest::Stall | AfterRequest::StallInBody
        ) {
            // Ends when the broker closes the connection.
            drop(socket.read(&mut request).await);
        }
    });
    url
}

/// The server may have carried out a request whose answer did not arrive, so the error must not
/// look like a definite failure. Only a connection that was never made proves that.
#[tokio::test]
async fn an_error_after_sending_leaves_the_outcome_unknown() {
    let fence = LiveEpochFence::initial();
    let broker = ScopedHttpCredentialBroker::new(fence.clone())
        .unwrap()
        .with_max_response_bytes(8);
    let request = |url: String| {
        let mut req = base_http_request(url, None, RedirectPolicy::DenyAll, fence.current());
        req.timeout_ms = 300;
        req
    };

    for after_request in [
        AfterRequest::Close,
        AfterRequest::Stall,
        AfterRequest::CloseInBody,
        AfterRequest::StallInBody,
        AfterRequest::SendTooMuch,
    ] {
        let whole = broker
            .execute_http(request(server_that_fails(after_request).await))
            .await
            .expect_err("there is no usable answer");
        let streamed = match broker
            .execute_http_stream(request(server_that_fails(after_request).await))
            .await
        {
            Err(error) => error,
            Ok(mut response) => loop {
                match response.chunks.recv().await {
                    Some(Ok(_)) => {}
                    Some(Err(error)) => break error,
                    None => panic!("{after_request:?} must be reported"),
                }
            },
        };
        for error in [whole, streamed] {
            let is_right_kind = match after_request {
                AfterRequest::Stall | AfterRequest::StallInBody => {
                    matches!(error, SdkError::TimedOut(_))
                }
                AfterRequest::Close | AfterRequest::CloseInBody | AfterRequest::SendTooMuch => {
                    matches!(error, SdkError::ConnectionLost(_))
                }
            };
            assert!(is_right_kind, "{after_request:?}: {error:?}");
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unused = format!("http://{}/v1", listener.local_addr().unwrap());
    drop(listener);
    let mut unanswered = request(unused);
    // Windows tries for about two seconds before it reports the refusal.
    unanswered.timeout_ms = 30_000;
    let refused = broker.execute_http(unanswered).await.unwrap_err();
    assert!(matches!(refused, SdkError::Internal(_)), "{refused:?}");
}

#[test]
fn an_encoded_slash_is_allowed_only_in_a_path_that_is_listed_exactly() {
    let listed = "/model/arn%3Aaws%3Abedrock%3Aprofile%2Fabc/converse-stream";
    let allowed = [listed.to_owned(), "/v1".to_owned()];
    assert!(path_matches_prefixes(listed, &allowed));
    for refused in [
        format!("{listed}/more"),
        "/v1/..%2Fadmin".to_owned(),
        "/v1/../admin".to_owned(),
        "/model/arn%3Aaws%3Abedrock%3Aprofile%2Fother/converse-stream".to_owned(),
    ] {
        assert!(!path_matches_prefixes(&refused, &allowed), "{refused}");
    }
    assert!(!path_matches_prefixes(
        "v1%2Fchat",
        &["v1%2Fchat".to_owned()]
    ));
}

#[tokio::test]
async fn fs_broker_write_remove_rename_enforces_readonly_default_epochs_and_caps() {
    let tmp = std::env::temp_dir().join(format!(
        "oms-sec-rt-write-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let fence = LiveEpochFence::initial();
    let broker = ConfinedFsCapBroker::new(fence.clone());
    let readonly_handle = ResourceHandleId::new("ws_ro").unwrap();
    let writable_handle = ResourceHandleId::new("ws_rw").unwrap();

    broker.register_root(BrokeredRoot::open_default(readonly_handle.clone(), &tmp).unwrap());
    let cur = fence.current();
    let err = broker
        .fs_write(HostFsWriteRequest {
            root_handle: readonly_handle,
            relative_path: RelativeResourcePath::parse("a.txt").unwrap(),
            content: b"nope".to_vec(),
            create_parents: false,
            overwrite: true,
            lease_epoch: cur.lease_epoch,
            policy_epoch: cur.policy_epoch,
            capability_epoch: cur.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::CapabilityDenied(_)));

    broker.register_root(
        BrokeredRoot::open_default(writable_handle.clone(), &tmp)
            .unwrap()
            .with_write_enabled(64),
    );
    const {
        assert!(DEFAULT_MAX_WRITE_BYTES >= 1024 * 1024);
    }

    let oversized = broker
        .fs_write(HostFsWriteRequest {
            root_handle: writable_handle.clone(),
            relative_path: RelativeResourcePath::parse("big.txt").unwrap(),
            content: vec![b'x'; 65],
            create_parents: false,
            overwrite: true,
            lease_epoch: cur.lease_epoch,
            policy_epoch: cur.policy_epoch,
            capability_epoch: cur.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(oversized, SdkError::CapabilityDenied(_)));

    let resp = broker
        .fs_write(HostFsWriteRequest {
            root_handle: writable_handle.clone(),
            relative_path: RelativeResourcePath::parse("src/main.rs").unwrap(),
            content: b"fn main() {}\n".to_vec(),
            create_parents: true,
            overwrite: true,
            lease_epoch: cur.lease_epoch,
            policy_epoch: cur.policy_epoch,
            capability_epoch: cur.capability_epoch,
        })
        .await
        .expect("broker fs_write must succeed");
    assert_eq!(resp.bytes_written, 13);

    broker
        .fs_rename(HostFsRenameRequest {
            root_handle: writable_handle.clone(),
            from_path: RelativeResourcePath::parse("src/main.rs").unwrap(),
            to_path: RelativeResourcePath::parse("src/lib.rs").unwrap(),
            create_parents: false,
            overwrite: false,
            lease_epoch: cur.lease_epoch,
            policy_epoch: cur.policy_epoch,
            capability_epoch: cur.capability_epoch,
        })
        .await
        .expect("broker fs_rename must succeed");
    assert_eq!(
        std::fs::read_to_string(tmp.join("src/lib.rs")).unwrap(),
        "fn main() {}\n"
    );

    fence.advance_capability(CapabilityEpoch::new(2));
    let stale_err = broker
        .fs_remove(HostFsRemoveRequest {
            root_handle: writable_handle.clone(),
            relative_path: RelativeResourcePath::parse("src/lib.rs").unwrap(),
            lease_epoch: cur.lease_epoch,
            policy_epoch: cur.policy_epoch,
            capability_epoch: cur.capability_epoch,
        })
        .await
        .unwrap_err();
    assert!(matches!(stale_err, SdkError::StaleEpoch(_)));
    assert!(tmp.join("src/lib.rs").exists());

    let fresh = fence.current();
    broker
        .fs_remove(HostFsRemoveRequest {
            root_handle: writable_handle,
            relative_path: RelativeResourcePath::parse("src/lib.rs").unwrap(),
            lease_epoch: fresh.lease_epoch,
            policy_epoch: fresh.policy_epoch,
            capability_epoch: fresh.capability_epoch,
        })
        .await
        .expect("broker fs_remove must succeed with fresh epochs");
    assert!(!tmp.join("src/lib.rs").exists());

    let _ = std::fs::remove_dir_all(&tmp);
}

/// The threads for blocking calls can all be busy, so an accepted call can start much later.
#[test]
fn a_file_operation_that_waits_for_a_thread_is_stopped_by_a_revocation() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .build()
        .unwrap();
    runtime.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let fence = LiveEpochFence::initial();
        let broker = ConfinedFsCapBroker::new(fence.clone());
        let handle = ResourceHandleId::new("ws").unwrap();
        broker.register_root(
            BrokeredRoot::open_default(handle.clone(), dir.path())
                .unwrap()
                .with_write_enabled(64),
        );

        for (revoke_root, expected) in [(false, "stale epoch"), (true, "revoked")] {
            let (release, blocked) = std::sync::mpsc::channel::<()>();
            let busy = tokio::task::spawn_blocking(move || blocked.recv().is_err());
            let live = fence.current();
            let request = HostFsWriteRequest {
                root_handle: handle.clone(),
                relative_path: RelativeResourcePath::parse("late.txt").unwrap(),
                content: b"late".to_vec(),
                create_parents: false,
                overwrite: true,
                lease_epoch: live.lease_epoch,
                policy_epoch: live.policy_epoch,
                capability_epoch: live.capability_epoch,
            };
            let writer = broker.clone();
            let write = tokio::spawn(async move { writer.fs_write(request).await });
            // Lets the write get as far as the queue of the thread pool.
            tokio::task::yield_now().await;
            if revoke_root {
                assert!(broker.revoke_root(&handle));
            } else {
                fence.bump_lease().unwrap();
            }
            drop(release);
            assert!(busy.await.unwrap());

            let error = write.await.unwrap().unwrap_err();
            assert!(error.to_string().contains(expected), "{error:?}");
            assert!(!dir.path().join("late.txt").exists());
        }
    });
}
