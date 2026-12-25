//! Tests of the `~/.oms/agent/{config.yml, models.yml}` catalog loader, and of provider turns
//! through the credential broker that it sets up.

#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    reason = "test code"
)]

use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use oms_contracts::{
    AttemptId, AuthorizationDomain, BranchId, CanonicalMessage, ContentBlock, ContentDigest,
    CredentialScope, HttpBrokerRequest, MessageRole, PromptCacheRoutingKey,
    ProviderAccountAffinity, ProviderEvent, ProviderFinishReason, ProviderRequestPlan,
    RedirectPolicy, RunId, SecretHandleId, SessionId, TurnId,
};
use oms_model_catalog::{
    load_live_model_from_agent_dir, load_live_model_from_agent_dir_with_env,
    load_live_model_from_yaml_strs, parse_yaml_to_json,
};
use oms_provider_openai::{
    MaxTokensField, OpenAiApiKind, OpenAiChatCompletionsConfig, OpenAiChatCompletionsProvider,
    PROVIDER_MODULE_ID, encode_chat_completions_request, encode_codex_responses_request,
    encode_responses_request,
};
use oms_sdk::{HttpCredentialBroker as _, SdkError};
use oms_security_runtime::{
    BrokerSecretEntry, LiveEpochFence, ProtectedSecret, ScopedHttpCredentialBroker,
    StreamingLiteralRedactor, canonical_origin,
};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};
use url::Url;

/// Read one HTTP request with its body, and return its headers.
async fn read_request_headers(stream: &mut TcpStream) -> BTreeMap<String, String> {
    let mut buf = Vec::with_capacity(4096);
    let header_end = loop {
        let mut tmp = [0u8; 1024];
        let n = stream.read(&mut tmp).await.expect("read HTTP request");
        if n == 0 {
            break buf.len();
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut headers = BTreeMap::new();
    let mut content_length = 0usize;

    for line in header_str.split("\r\n").skip(1) {
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let val = value.trim().to_owned();
            if key == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }

    let already_read_body = buf.len().saturating_sub(header_end);
    if content_length > already_read_body {
        let mut rest = vec![0u8; content_length - already_read_body];
        stream
            .read_exact(&mut rest)
            .await
            .expect("read HTTP request body");
    }

    headers
}

fn build_scoped_broker_for_url(
    endpoint_url: &str,
    handle_name: &str,
    secret_literal: &str,
) -> (SecretHandleId, Arc<ScopedHttpCredentialBroker>) {
    let parsed = Url::parse(endpoint_url).expect("valid URL");
    let origin = canonical_origin(&parsed).expect("canonical origin");
    let handle = SecretHandleId::new(handle_name).expect("valid handle");

    let redactor = StreamingLiteralRedactor::with_default_limit(vec![ProtectedSecret::new(
        handle_name,
        secret_literal.as_bytes().to_vec(),
        b"[REDACTED]".to_vec(),
    )])
    .expect("redactor");

    let broker = ScopedHttpCredentialBroker::new(LiveEpochFence::initial())
        .expect("broker")
        .with_redactor(redactor)
        .expect("redactor attachment");
    broker
        .register_secret(
            BrokerSecretEntry::new(
                handle.clone(),
                secret_literal,
                vec![origin],
                vec![parsed.path().to_owned()],
            )
            .expect("secret entry")
            .with_max_redirect_policy(RedirectPolicy::SameOriginOnly),
        )
        .expect("register secret");

    (handle, Arc::new(broker))
}

fn mk_user_plan(model: &str, text: &str) -> ProviderRequestPlan {
    ProviderRequestPlan {
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        run_id: RunId::initial(),
        turn_id: TurnId::new(1),
        attempt_id: AttemptId::initial(),
        model: model.to_owned(),
        messages: vec![CanonicalMessage {
            entry_id: 1,
            parent_entry_id: None,
            turn_id: TurnId::new(1),
            role: MessageRole::User,
            content: vec![ContentBlock::Text {
                text: text.to_owned(),
            }],
            created_at_unix_ms: 1_700_100_000_001,
            injection_receipts: Vec::new(),
        }],
        tools: Vec::new(),
        rendered_contributions: Vec::new(),
        replay_attachments: Vec::new(),
        continuation: None,
        projection_constraints: None,
        cache_routing_key: Some(PromptCacheRoutingKey::new("cache-chat-main").unwrap()),
        prefix_fingerprint: None,
        authorization_domain: AuthorizationDomain::new("domain-chat-test").unwrap(),
        plan_digest: ContentDigest::sha256_of(b"chat-plan-1"),
    }
}

async fn drain_events(mut rx: mpsc::Receiver<ProviderEvent>) -> Vec<ProviderEvent> {
    let mut out = Vec::new();
    while let Some(ev) = rx.recv().await {
        out.push(ev);
    }
    out
}

// ============================================================================
// B5: Cross-Origin HTTP 302 Redirect Rejected Fail-Closed Without Credential Leak
// ============================================================================

#[tokio::test]
async fn b5_cross_origin_http_302_redirect_rejected_fail_closed_by_broker() {
    let canary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let canary_addr = canary_listener.local_addr().unwrap();
    let canary_hits = Arc::new(AtomicUsize::new(0));
    let canary_hits_srv = Arc::clone(&canary_hits);

    let _canary_task = tokio::spawn(async move {
        while let Ok((mut sock, _)) = canary_listener.accept().await {
            canary_hits_srv.fetch_add(1, Ordering::SeqCst);
            let _ = sock.shutdown().await;
        }
    });

    let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin_listener.local_addr().unwrap();
    let origin_endpoint = format!("http://{origin_addr}/v1/chat/completions");
    let cross_origin_target = format!("http://{canary_addr}/v1/chat/completions");

    let origin_task = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut socket, _) = origin_listener.accept().await.unwrap();
            let _ = read_request_headers(&mut socket).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {cross_origin_target}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
            let _ = socket.shutdown().await;
        }
    });

    let secret_value = "sk-synthetic-b5-top-secret-never-exfiltrate-999111";
    let (secret_handle, broker) =
        build_scoped_broker_for_url(&origin_endpoint, "test4-b5-handle", secret_value);

    let plan = mk_user_plan("qwen3-32b-fp8", "Ping");

    // 4A: Default `RedirectPolicy::DenyAll` rejects 302 immediately
    let cfg_deny = OpenAiChatCompletionsConfig::new(
        &origin_endpoint,
        "qwen3-32b-fp8",
        ProviderAccountAffinity::new("acct-b5").unwrap(),
        secret_handle.clone(),
    );
    assert_eq!(cfg_deny.redirect_policy, RedirectPolicy::DenyAll);
    let provider_deny =
        OpenAiChatCompletionsProvider::new(cfg_deny, Arc::clone(&broker) as _).unwrap();
    let (tx1, _rx1) = mpsc::channel(16);
    let err1 = provider_deny
        .stream_turn_typed(plan.clone(), tx1)
        .await
        .expect_err("302 redirect MUST be denied by RedirectPolicy::DenyAll");
    assert!(
        err1.to_string().contains("RedirectPolicy::DenyAll"),
        "unexpected error: {err1}"
    );
    assert!(
        !err1.to_string().contains(secret_value),
        "error message MUST NEVER contain raw secret"
    );

    // 4B: Even under `RedirectPolicy::SameOriginOnly`, cross-origin 302 redirect is denied before following!
    let cfg_same = OpenAiChatCompletionsConfig::new(
        &origin_endpoint,
        "qwen3-32b-fp8",
        ProviderAccountAffinity::new("acct-b5").unwrap(),
        secret_handle,
    )
    .with_redirect_policy(RedirectPolicy::SameOriginOnly);
    let provider_same =
        OpenAiChatCompletionsProvider::new(cfg_same, Arc::clone(&broker) as _).unwrap();
    let (tx2, _rx2) = mpsc::channel(16);
    let err2 = provider_same
        .stream_turn_typed(plan, tx2)
        .await
        .expect_err("cross-origin 302 redirect MUST be denied by SameOriginOnly");
    assert!(
        err2.to_string().contains("cross-origin redirect denied"),
        "unexpected error: {err2}"
    );
    assert!(!err2.to_string().contains(secret_value));

    origin_task.await.unwrap();
    assert_eq!(
        canary_hits.load(Ordering::SeqCst),
        0,
        "cross-origin redirect target MUST receive ZERO requests and ZERO credentials"
    );
}

// ============================================================================
// `~/.oms/agent/{config.yml, models.yml}` Loader, Debug Redaction & Env Fallback
// ============================================================================

#[test]
fn catalog_key_shorter_than_eight_bytes_is_not_a_redaction_rule() {
    let load = |api_key: &str| {
        let models_yml = format!(
            "providers:\n  local:\n    baseUrl: https://llm.example.com/v1\n    api: openai-completions\n    apiKey: \"{api_key}\"\n    models:\n      - id: mock\n        name: Mock\n"
        );
        load_live_model_from_yaml_strs(
            Some("modelRoles:\n  default: local/mock\n"),
            &models_yml,
            None,
            None,
        )
        .expect("load catalog")
    };

    let short = load("localxx");
    assert_eq!(
        short.redactor.redact_bytes(b"fix src/localxx.rs"),
        b"fix src/localxx.rs"
    );
    assert_eq!(short.protected_secret.literal, b"localxx");
    assert!(
        !short
            .http_broker
            .scrub_diagnostic("rejected key localxx")
            .contains("localxx"),
        "the broker must still hold the key"
    );

    let long = load("localxxx");
    assert_eq!(
        long.redactor.redact_bytes(b"key localxxx"),
        b"key [REDACTED]"
    );
}

#[test]
fn a_key_that_is_not_text_is_not_replaced_by_the_openai_key() {
    let tmp = tempfile::tempdir().unwrap();
    let load = |api_key: &str| {
        std::fs::write(
            tmp.path().join("models.yml"),
            format!(
                "providers:\n  other:\n    baseUrl: https://other.example.com/v1\n    apiKey: {api_key}\n    models:\n      - id: mock\n"
            ),
        )
        .unwrap();
        load_live_model_from_agent_dir_with_env(tmp.path(), None, None, |name| {
            (name == "OPENAI_API_KEY").then(|| "sk-of-openai-0123456789".to_owned())
        })
    };
    let error = load("1234567890123").unwrap_err().to_string();
    assert!(error.contains("put it in quotes"), "{error}");
    assert!(!error.contains("1234567890123"), "{error}");

    let loaded = load("\"1234567890123\"").unwrap();
    assert_eq!(loaded.protected_secret.literal, b"1234567890123");
}

#[test]
fn missing_api_key_in_catalog_only_falls_back_for_official_openai_endpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let load_with_url = |base_url: &str| {
        std::fs::write(
            tmp.path().join("models.yml"),
            format!(
                "providers:\n  custom:\n    baseUrl: {base_url}\n    models:\n      - id: mock\n"
            ),
        )
        .unwrap();
        load_live_model_from_agent_dir_with_env(tmp.path(), None, None, |name| {
            (name == "OPENAI_API_KEY").then(|| "sk-of-openai-0123456789".to_owned())
        })
    };

    let err = load_with_url("https://other.example.com/v1")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("restricted to https://api.openai.com"),
        "{err}"
    );
    assert!(err.contains("apiKey: ${OPENAI_API_KEY}"), "{err}");
    assert!(!err.contains("sk-of-openai-0123456789"), "{err}");

    let err_http = load_with_url("http://api.openai.com/v1")
        .unwrap_err()
        .to_string();
    assert!(err_http.contains("start with `https://`"), "{err_http}");
    assert!(!err_http.contains("OPENAI_API_KEY"), "{err_http}");
    assert!(!err_http.contains("sk-of-openai-0123456789"), "{err_http}");

    let err_port = load_with_url("https://api.openai.com:8443/v1")
        .unwrap_err()
        .to_string();
    assert!(
        err_port.contains("restricted to https://api.openai.com"),
        "{err_port}"
    );

    let loaded = load_with_url("https://api.openai.com/v1").unwrap();
    assert_eq!(loaded.protected_secret.literal, b"sk-of-openai-0123456789");
}

#[tokio::test]
async fn catalog_key_is_bound_to_its_account_and_endpoint_and_can_be_retargeted() {
    let load = |api_key: &str| {
        let models_yml = format!(
            "providers:\n  local:\n    baseUrl: https://llm.example.com/v1\n    api: openai-completions\n    apiKey: \"{api_key}\"\n    models:\n      - id: mock\n        name: Mock\n"
        );
        load_live_model_from_yaml_strs(
            Some("modelRoles:\n  default: local/mock\n"),
            &models_yml,
            None,
            None,
        )
        .expect("load catalog")
    };
    let mut loaded = load("sk-catalog-account-one");
    let account = loaded.profile.account_affinity().unwrap();
    assert_eq!(
        account,
        load("sk-catalog-account-one")
            .profile
            .account_affinity()
            .unwrap()
    );
    assert_ne!(
        account,
        load("sk-catalog-account-two")
            .profile
            .account_affinity()
            .unwrap(),
        "two keys of one provider are two accounts"
    );
    assert!(!format!("{loaded:?} {account}").contains("sk-catalog"));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "http://{}/v1/chat/completions",
        listener.local_addr().unwrap()
    );
    loaded.retarget_endpoint(&endpoint).unwrap();
    assert_eq!(loaded.profile.endpoint_url, endpoint);

    let epochs = loaded.epochs.current();
    let request = HttpBrokerRequest {
        method: "POST".to_owned(),
        url: endpoint,
        headers: BTreeMap::new(),
        body: Vec::new(),
        secret_handle: Some(loaded.profile.secret_handle.clone()),
        credential_header: None,
        credential_prefix: Some("Bearer ".to_owned()),
        credential_scope: Some(CredentialScope {
            provider_instance: PROVIDER_MODULE_ID.to_owned(),
            account,
        }),
        redirect_policy: RedirectPolicy::DenyAll,
        timeout_ms: 5_000,
        lease_epoch: epochs.lease_epoch,
        policy_epoch: epochs.policy_epoch,
        capability_epoch: epochs.capability_epoch,
    };
    let refused = [
        HttpBrokerRequest {
            credential_scope: None,
            ..request.clone()
        },
        HttpBrokerRequest {
            method: "GET".to_owned(),
            ..request.clone()
        },
        HttpBrokerRequest {
            url: "https://llm.example.com/v1/chat/completions".to_owned(),
            ..request.clone()
        },
    ];
    for request in refused {
        let err = loaded.http_broker.execute_http(request).await.unwrap_err();
        assert!(matches!(err, SdkError::CapabilityDenied(_)), "{err:?}");
    }

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let headers = read_request_headers(&mut socket).await;
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        headers.get("authorization").cloned()
    });
    let response = loaded.http_broker.execute_http(request).await.unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(
        server.await.unwrap().as_deref(),
        Some("Bearer sk-catalog-account-one")
    );
}

#[test]
fn oms_agent_catalog_loader_local_vllm_fixture_redaction_and_env_fallback() {
    let tmp = tempfile::tempdir().expect("tempdir");

    let synthetic_secret = "sk-synthetic-local-vllm-fixture-key-do-not-leak-864209";

    let config_yml = concat!(
        "update:\n",
        "  auto: true\n",
        "setupVersion: 3\n",
        "recap:\n",
        "  enabled: false\n",
        "extendedContext: true\n",
        "modelRoles:\n",
        "  default: local-vllm/qwen3-32b-fp8:high\n",
        "dev:\n",
        "  autoqaConsent: denied\n",
        "model:\n",
        "  toolCallLoopGuard:\n",
        "    threshold: 2\n",
    );

    let models_yml = format!(
        concat!(
            "providers:\n",
            "  local-vllm:\n",
            "    baseUrl: https://llm.example.com/v1\n",
            "    api: openai-completions\n",
            "    apiKey: \"{secret}\"\n",
            "    compat:\n",
            "      thinkingFormat: qwen-chat-template\n",
            "      qwenPreserveThinking: false\n",
            "      stripThinkingHistory: true\n",
            "      qwenTemplateReasoningEffort: true\n",
            "      supportsDeveloperRole: false\n",
            "      supportsReasoningEffort: true\n",
            "      supportsStore: false\n",
            "      maxTokensField: max_tokens\n",
            "    models:\n",
            "      - id: qwen3-32b-fp8\n",
            "        name: Qwen3-32B FP8 (local-vllm)\n",
            "        reasoning: true\n",
            "        input:\n",
            "          - text\n",
            "        contextWindow: 131072\n",
            "        maxTokens: 65536\n",
            "        thinking:\n",
            "          mode: effort\n",
            "          efforts:\n",
            "            - low\n",
            "            - high\n",
            "            - xhigh\n",
        ),
        secret = synthetic_secret
    );

    std::fs::write(tmp.path().join("config.yml"), config_yml).unwrap();
    std::fs::write(tmp.path().join("models.yml"), &models_yml).unwrap();

    let loaded = load_live_model_from_agent_dir(tmp.path(), None, None)
        .expect("load synthetic ~/.oms/agent catalog");
    let profile = &loaded.profile;

    assert_eq!(profile.provider_id, "local-vllm");
    assert_eq!(profile.model_id, "qwen3-32b-fp8");
    assert_eq!(profile.display_name, "Qwen3-32B FP8 (local-vllm)");
    assert_eq!(profile.thinking_effort, "high");
    assert_eq!(profile.context_window_tokens, 131_072);
    assert_eq!(profile.max_output_tokens, 65_536);
    assert_eq!(profile.api_kind, OpenAiApiKind::ChatCompletions);
    assert_eq!(
        profile.endpoint_url,
        "https://llm.example.com/v1/chat/completions"
    );
    assert!(!profile.compat.supports_developer_role);
    assert!(profile.compat.strip_thinking_history);
    assert!(profile.compat.qwen_template_reasoning_effort);
    assert!(profile.compat.supports_reasoning_effort);
    assert!(profile.compat.include_reasoning_effort);
    assert_eq!(profile.compat.max_tokens_field, MaxTokensField::MaxTokens);
    assert_eq!(
        profile.compat.thinking_format.as_deref(),
        Some("qwen-chat-template")
    );

    // Verify Debug output prints `<redacted>` and contains ZERO bytes of the fixture `apiKey`!
    let profile_dbg = format!("{profile:?}");
    let bundle_dbg = format!("{loaded:?}");
    assert!(profile_dbg.contains("<redacted>"));
    assert!(bundle_dbg.contains("<redacted>"));
    assert!(
        !profile_dbg.contains(synthetic_secret),
        "ResolvedLiveModelProfile Debug MUST NEVER leak apiKey"
    );
    assert!(
        !bundle_dbg.contains(synthetic_secret),
        "LoadedLiveModelProfile Debug MUST NEVER leak apiKey"
    );

    // Verify `StreamingLiteralRedactor` scrubs the fixture `apiKey` across arbitrary 3-byte chunks!
    let diagnostic_leak = format!("Upstream failed with token {synthetic_secret} on retry");
    let mut stream_redactor = loaded.redactor.clone();
    let mut scrubbed_stream = Vec::new();
    for chunk in diagnostic_leak.as_bytes().chunks(3) {
        scrubbed_stream.extend_from_slice(&stream_redactor.push_chunk(chunk));
    }
    scrubbed_stream.extend_from_slice(&stream_redactor.finish());
    let scrubbed_str = String::from_utf8(scrubbed_stream).unwrap();
    assert_eq!(
        scrubbed_str,
        "Upstream failed with token [REDACTED] on retry"
    );
    assert!(!scrubbed_str.contains(synthetic_secret));

    // Also verify `ScopedHttpCredentialBroker::scrub_diagnostic` scrubs the registered secret.
    let broker_scrubbed = loaded.http_broker.scrub_diagnostic(&diagnostic_leak);
    assert!(!broker_scrubbed.contains(synthetic_secret));
    assert!(broker_scrubbed.contains("[REDACTED]"));

    // Verify flow-style YAML (`{ default: ... }` and `efforts: ["low", "high", "xhigh"]`) also parses identically!
    let flow_doc = parse_yaml_to_json(
        r#"
modelRoles: { default: "local-vllm/qwen3-32b-fp8:xhigh" }
efforts: ["low", "high", "xhigh"]
"#,
    )
    .unwrap();
    assert_eq!(
        flow_doc["modelRoles"]["default"],
        json!("local-vllm/qwen3-32b-fp8:xhigh")
    );
    assert_eq!(flow_doc["efforts"], json!(["low", "high", "xhigh"]));

    // Block scalars keep the relative indentation of deeper lines.
    assert_eq!(
        parse_yaml_to_json("k: |\n  a\n    b\n  c\n").unwrap(),
        json!({ "k": "a\n  b\nc\n" })
    );
    // Folding joins lines at the base indentation, but not around a deeper line.
    assert_eq!(
        parse_yaml_to_json("k: >-\n  a\n  b\n    c\n  d\n  e\nnext: 1\n").unwrap(),
        json!({ "k": "a b\n  c\nd e", "next": 1 })
    );

    // Verify fallback discovery from `OPENAI_API_KEY` + `OPENAI_BASE_URL` + `OMS_MODEL`
    // when `~/.oms/agent/models.yml` is absent!
    let empty_agent_dir = tempfile::tempdir().expect("empty agent dir");
    let env_secret = "sk-synthetic-env-fallback-key-55443322";
    let env_loaded = load_live_model_from_agent_dir_with_env(
        empty_agent_dir.path(),
        None,
        None,
        |var| match var {
            "OPENAI_API_KEY" => Some(env_secret.to_owned()),
            "OPENAI_BASE_URL" => Some("http://127.0.0.1:11434/v1".to_owned()),
            "OMS_MODEL" => Some("ollama/qwen3-coder:low".to_owned()),
            _ => None,
        },
    )
    .expect("env fallback discovery");

    assert_eq!(env_loaded.profile.provider_id, "ollama");
    assert_eq!(env_loaded.profile.model_id, "qwen3-coder");
    assert_eq!(env_loaded.profile.thinking_effort, "low");
    assert_eq!(env_loaded.profile.api_kind, OpenAiApiKind::ChatCompletions);
    assert_eq!(
        env_loaded.profile.endpoint_url,
        "http://127.0.0.1:11434/v1/chat/completions"
    );
    assert!(!format!("{env_loaded:?}").contains(env_secret));
    assert_eq!(
        String::from_utf8(env_loaded.redactor.redact_bytes(env_secret.as_bytes())).unwrap(),
        "[REDACTED]"
    );
}

// ============================================================================
// End-to-End Catalog `build_provider()` + Live Epoch Bump + Unclosed `<think>` EOF
// ============================================================================

#[tokio::test]
async fn catalog_build_provider_end_to_end_live_epochs_and_unclosed_think_eof() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let captured_auth = Arc::new(Mutex::new(None));
    let captured_auth_srv = Arc::clone(&captured_auth);

    // Server streams an unclosed `<think>` block truncated by `finish_reason: "length"` (max_tokens)
    // to verify EOF inside `<think>` routes remaining text to reasoning and NEVER leaks `<think>`!
    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let headers = read_request_headers(&mut socket).await;
        *captured_auth_srv.lock().unwrap() = headers.get("authorization").cloned();

        let sse = concat!(
            "data: {\"id\":\"chatcmpl-e2e-8\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"<thi\"}}]}\n\n",
            "data: {\"id\":\"chatcmpl-e2e-8\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"nk>Deep reasoning cut off at max_tokens\"},\"finish_reason\":\"length\"}],\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":16,\"total_tokens\":46}}\n\n",
            "data: [DONE]\n\n"
        );
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse}"
        );
        // Fragment TCP writes into tiny 3-byte chunks to exercise the broker transport!
        for tcp_chunk in http.as_bytes().chunks(3) {
            socket.write_all(tcp_chunk).await.unwrap();
            socket.flush().await.unwrap();
        }
        let _ = socket.shutdown().await;
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    let config_yml = "modelRoles:\n  default: local-vllm/qwen3-32b-fp8:xhigh\n";
    let models_yml = format!(
        concat!(
            "providers:\n",
            "  local-vllm:\n",
            "    baseUrl: http://{addr}/v1\n",
            "    api: openai-completions\n",
            "    apiKey: \"${{LOCAL_VLLM_TEST_TOKEN}}\"\n",
            "    compat:\n",
            "      thinkingFormat: qwen-chat-template\n",
            "      qwenTemplateReasoningEffort: true\n",
            "      supportsDeveloperRole: false\n",
            "      supportsReasoningEffort: true\n",
            "      stripThinkingHistory: true\n",
            "      maxTokensField: max_tokens\n",
            "    models:\n",
            "      - id: qwen3-32b-fp8\n",
            "        name: Qwen3-32B FP8 (local-vllm)\n",
            "        reasoning: true\n",
            "        contextWindow: 131072\n",
            "        maxTokens: 65536\n",
        ),
        addr = addr
    );
    std::fs::write(tmp.path().join("config.yml"), config_yml).unwrap();
    std::fs::write(tmp.path().join("models.yml"), models_yml).unwrap();

    let epochs = LiveEpochFence::initial();
    // Bump lease & policy epochs before building provider, and bump capability epoch AFTER building!
    epochs.bump_lease().unwrap();
    epochs.bump_policy().unwrap();

    let env_token = "sk-synthetic-env-indirection-token-314159";
    let loaded =
        load_live_model_from_agent_dir_with_env(tmp.path(), None, Some(epochs.clone()), |name| {
            if name == "LOCAL_VLLM_TEST_TOKEN" {
                Some(env_token.to_owned())
            } else {
                None
            }
        })
        .expect("load catalog with ${VAR} apiKey indirection");

    assert_eq!(loaded.profile.thinking_effort, "xhigh");
    let unified_provider = loaded.build_provider().expect("build unified provider");
    assert_eq!(unified_provider.api_kind(), OpenAiApiKind::ChatCompletions);
    assert_eq!(unified_provider.model(), "qwen3-32b-fp8");

    // Advance capability epoch live: the provider must read the new epoch from the fence.
    epochs.bump_capability().unwrap();

    let plan = mk_user_plan("", "Think deeply");

    let (tx, rx) = mpsc::channel(32);
    let res = unified_provider
        .stream_turn_typed(plan, tx)
        .await
        .expect("live brokered turn succeeds with synchronized epochs");
    let events = drain_events(rx).await;
    server_task.await.unwrap();

    assert_eq!(
        captured_auth.lock().unwrap().as_deref(),
        Some("Bearer sk-synthetic-env-indirection-token-314159")
    );
    assert_eq!(res.finish_reason, ProviderFinishReason::Length);
    assert_eq!(
        res.assistant_content,
        vec![ContentBlock::Reasoning {
            text: "Deep reasoning cut off at max_tokens".to_owned(),
            signature: None,
        }]
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, ProviderEvent::TextDelta { .. })),
        "unclosed <think> block at EOF MUST NOT leak into visible TextDelta"
    );
}

// ============================================================================
// Catalog Respect for `supportsReasoningEffort`
// ============================================================================

#[test]
fn catalog_reasoning_effort_opt_out_and_responses_effort() {
    let plan = mk_user_plan("o4-mini", "Verify effort propagation.");

    // Catalog `models.yml` with `supportsReasoningEffort: false` keeps `"reasoning_effort"`
    // omitted even when a role specifies `:high` (and even if `with_reasoning_effort` is called later).
    let catalog_config_yml = "modelRoles:\n  default: legacy-chat/plain-model:high\n";
    let catalog_models_yml = concat!(
        "providers:\n",
        "  legacy-chat:\n",
        "    baseUrl: https://legacy.example.com/v1\n",
        "    api: openai-completions\n",
        "    apiKey: \"sk-synthetic-catalog-optout\"\n",
        "    compat:\n",
        "      supportsReasoningEffort: false\n",
        "    models:\n",
        "      - id: plain-model\n",
        "        name: Plain Model\n",
        "        reasoning: true\n",
    );
    let loaded_chat =
        load_live_model_from_yaml_strs(Some(catalog_config_yml), catalog_models_yml, None, None)
            .expect("load catalog with supportsReasoningEffort: false");
    let cat_chat_cfg = loaded_chat.profile.to_chat_completions_config().unwrap();
    assert!(!cat_chat_cfg.compat.supports_reasoning_effort);
    let cat_encoded =
        encode_chat_completions_request(&cat_chat_cfg, &plan, 1_700_100_050_000).unwrap();
    assert!(
        cat_encoded.body.get("reasoning_effort").is_none(),
        "catalog supportsReasoningEffort: false must not emit reasoning_effort"
    );
    let cat_chat_after_builder = cat_chat_cfg.with_reasoning_effort("high");
    assert!(!cat_chat_after_builder.compat.supports_reasoning_effort);

    // Catalog `models.yml` with `api: openai-responses` propagates `:high` into
    // `OpenAiResponsesConfig::reasoning_effort` and emits `"reasoning": { "effort": "high" }`.
    let resp_config_yml = "modelRoles:\n  default: openai-resp/gpt-5.4:high\n";
    let resp_models_yml = concat!(
        "providers:\n",
        "  openai-resp:\n",
        "    baseUrl: https://api.openai.com/v1\n",
        "    api: openai-responses\n",
        "    apiKey: \"sk-synthetic-responses\"\n",
        "    models:\n",
        "      - id: gpt-5.4\n",
        "        name: GPT-5.4\n",
        "        reasoning: true\n",
    );
    let loaded_resp =
        load_live_model_from_yaml_strs(Some(resp_config_yml), resp_models_yml, None, None)
            .expect("load openai-responses catalog");
    let resp_cfg = loaded_resp.profile.to_responses_config().unwrap();
    assert_eq!(resp_cfg.reasoning_effort.as_deref(), Some("high"));
    let resp_encoded = encode_responses_request(&resp_cfg, &plan, 1_700_100_050_000).unwrap();
    assert_eq!(resp_encoded.body["reasoning"], json!({ "effort": "high" }));
}

#[tokio::test]
async fn codex_responses_catalog_profile_resolves_endpoint_and_streams_brokered_turn() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let captured_headers = Arc::new(Mutex::new(BTreeMap::new()));
    let captured_headers_srv = Arc::clone(&captured_headers);

    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let headers = read_request_headers(&mut socket).await;
        *captured_headers_srv.lock().unwrap() = headers;

        let sse = concat!(
            "event: response.created\n",
            "data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_codex_cat\",\"status\":\"in_progress\",\"store\":false}}\n\n",
            "event: response.output_text.delta\n",
            "data: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"delta\":\"Codex ok\"}\n\n",
            "event: response.completed\n",
            "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_codex_cat\",\"status\":\"completed\",\"store\":false,\"usage\":{\"input_tokens\":10,\"output_tokens\":2}}}\n\n"
        );
        let http = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n{sse}"
        );
        socket.write_all(http.as_bytes()).await.unwrap();
        let _ = socket.shutdown().await;
    });

    let codex_token = "eyJ.codex-catalog-secret-token-0123456789.sig";
    let models_yml = format!(
        concat!(
            "providers:\n",
            "  openai-codex:\n",
            "    baseUrl: http://{addr}/backend-api\n",
            "    api: openai-codex-responses\n",
            "    apiKey: \"{token}\"\n",
            "    models:\n",
            "      - id: gpt-5.4\n",
            "        name: GPT-5.4 Codex\n",
            "        reasoning: true\n",
        ),
        addr = addr,
        token = codex_token
    );
    let loaded = load_live_model_from_yaml_strs(
        Some("modelRoles:\n  default: openai-codex/gpt-5.4:xhigh\n"),
        &models_yml,
        None,
        None,
    )
    .expect("load openai-codex-responses catalog");

    assert_eq!(loaded.profile.api_kind, OpenAiApiKind::CodexResponses);
    assert_eq!(
        loaded.profile.endpoint_url,
        format!("http://{addr}/backend-api/codex/responses")
    );
    assert!(!format!("{loaded:?}").contains(codex_token));

    let codex_cfg = loaded.profile.to_codex_responses_config().unwrap();
    assert_eq!(codex_cfg.endpoint_url, loaded.profile.endpoint_url);
    assert_eq!(codex_cfg.reasoning_effort.as_deref(), Some("xhigh"));
    let plan = mk_user_plan("gpt-5.4", "Ping Codex");
    let encoded = encode_codex_responses_request(&codex_cfg, &plan, 1_700_100_050_000).unwrap();
    assert_eq!(encoded.body["store"], json!(false));
    assert_eq!(encoded.body["reasoning"]["effort"], json!("xhigh"));

    let provider = loaded.build_provider().expect("build Codex provider");
    assert_eq!(provider.api_kind(), OpenAiApiKind::CodexResponses);
    assert_eq!(provider.endpoint_url(), loaded.profile.endpoint_url);

    let (tx, rx) = mpsc::channel(16);
    let result = provider
        .stream_turn_typed(plan, tx)
        .await
        .expect("brokered Codex streaming turn succeeds");
    let _events = drain_events(rx).await;
    server_task.await.unwrap();

    let headers = captured_headers.lock().unwrap().clone();
    assert_eq!(
        headers.get("authorization").map(String::as_str),
        Some(format!("Bearer {codex_token}").as_str())
    );
    assert_eq!(headers.get("originator").map(String::as_str), Some("oms"));
    assert_eq!(
        headers.get("x-codex-routing-hint").map(String::as_str),
        Some("model=gpt-5.4")
    );
    assert_eq!(result.finish_reason, ProviderFinishReason::Stop);
    assert_eq!(
        result.assistant_content,
        vec![ContentBlock::Text {
            text: "Codex ok".to_owned()
        }]
    );

    // Env fallback with `OMS_OPENAI_API=codex-responses` defaults to the official Codex endpoint.
    let empty_dir = tempfile::tempdir().unwrap();
    let env_loaded =
        load_live_model_from_agent_dir_with_env(empty_dir.path(), None, None, |var| match var {
            "OPENAI_API_KEY" => Some("eyJ.env-codex-token-9876543210.sig".to_owned()),
            "OMS_OPENAI_API" => Some("codex-responses".to_owned()),
            "OMS_MODEL" => Some("openai-codex/gpt-5.4:medium".to_owned()),
            _ => None,
        })
        .expect("env fallback for codex-responses");
    assert_eq!(env_loaded.profile.api_kind, OpenAiApiKind::CodexResponses);
    assert_eq!(
        env_loaded.profile.endpoint_url,
        "https://chatgpt.com/backend-api/codex/responses"
    );

    // Empty endpoint_url must fail closed when constructing `CodexResponsesConfig`.
    let mut bad_profile = env_loaded.profile;
    bad_profile.endpoint_url.clear();
    assert!(bad_profile.to_codex_responses_config().is_err());
}

#[test]
fn retarget_endpoint_blocks_ssrf_plaintext_and_redacts_debug_and_errors() {
    let models_yml = concat!(
        "providers:\n",
        "  own:\n",
        "    baseUrl: https://llm.example.com/v1\n",
        "    api: openai-completions\n",
        "    apiKey: \"sk-retarget-test-0123456789\"\n",
        "    models:\n",
        "      - id: mock\n",
    );
    let mut loaded = load_live_model_from_yaml_strs(None, models_yml, Some("own/mock"), None)
        .expect("load valid profile");
    let original_url = loaded.profile.endpoint_url.clone();

    for forbidden in [
        "http://169.254.169.254/latest/meta-data",
        "https://169.254.169.254/latest/meta-data",
        "http://api.example.com/v1/chat/completions",
        "https://api.example.com/v1?api_key=sk-leak-9999",
        "https://user:secretpass-9999@api.example.com/v1/chat/completions",
        "https://[64:ff9b:1:a9fe:a9:fe00:0101:0101]/v1",
    ] {
        let err = loaded
            .retarget_endpoint(forbidden)
            .expect_err("retarget_endpoint must fail closed on unsafe or secret-bearing URL");
        let err_msg = err.to_string();
        assert!(
            !err_msg.contains("secretpass-9999"),
            "error leaked userinfo password: {err_msg}"
        );
        assert!(
            !err_msg.contains("sk-leak-9999"),
            "error leaked query secret: {err_msg}"
        );
        assert_eq!(loaded.profile.endpoint_url, original_url);
    }

    // Valid loopback HTTP and remote HTTPS endpoints remain accepted.
    loaded
        .retarget_endpoint("http://127.0.0.1:8080/v1/chat/completions")
        .expect("loopback http retarget allowed");
    loaded
        .retarget_endpoint("https://api.example.com/v1/chat/completions")
        .expect("remote https retarget allowed");

    // Debug formatting of `ResolvedLiveModelProfile` redacts query strings and embedded userinfo.
    let mut dirty_profile = loaded.profile;
    dirty_profile.endpoint_url =
        "https://user:secretpass-9999@api.example.com/v1?api_key=sk-leak-9999".to_owned();
    let dbg = format!("{dirty_profile:?}");
    assert!(!dbg.contains("secretpass-9999"), "Debug leaked pass: {dbg}");
    assert!(!dbg.contains("sk-leak-9999"), "Debug leaked query: {dbg}");
}

#[test]
fn discovery_fails_closed_on_invalid_base_url_or_api_checks_exact_openai_host_and_infers_codex() {
    // 1. Mistyped or empty `baseUrl` on a curated preset provider must fail closed rather than
    //    falling back to the hosted preset cloud endpoint.
    for bad_yaml in [
        "providers:\n  deepseek:\n    baseUrl: 12345\n    apiKey: \"sk-test-0123456789\"\n",
        "providers:\n  deepseek:\n    baseUrl: \"\"\n    apiKey: \"sk-test-0123456789\"\n",
        "providers:\n  deepseek:\n    api: 123\n    apiKey: \"sk-test-0123456789\"\n",
        "providers:\n  deepseek:\n    api: \"\"\n    apiKey: \"sk-test-0123456789\"\n",
    ] {
        let res =
            load_live_model_from_yaml_strs(None, bad_yaml, Some("deepseek/deepseek-flash"), None);
        assert!(
            res.is_err(),
            "expected invalid provider baseUrl/api to fail closed for:\n{bad_yaml}"
        );
    }

    // 2. Env-only fallback must use exact parsed host check for `api.openai.com` (not substring).
    let empty_dir = tempfile::tempdir().unwrap();
    let lookalike =
        load_live_model_from_agent_dir_with_env(empty_dir.path(), None, None, |var| match var {
            "OPENAI_API_KEY" => Some("sk-env-test-0123456789".to_owned()),
            "OPENAI_BASE_URL" => Some("https://api.openai.com.evil.example/v1".to_owned()),
            "OMS_MODEL" => Some("openai/gpt-5.4".to_owned()),
            _ => None,
        })
        .expect("lookalike https host parses with generic compat");
    assert!(!lookalike.profile.compat.supports_developer_role);
    assert!(!lookalike.profile.compat.supports_store);

    let official =
        load_live_model_from_agent_dir_with_env(empty_dir.path(), None, None, |var| match var {
            "OPENAI_API_KEY" => Some("sk-env-test-0123456789".to_owned()),
            "OPENAI_BASE_URL" => Some("https://api.openai.com/v1".to_owned()),
            "OMS_MODEL" => Some("openai/gpt-5.4".to_owned()),
            _ => None,
        })
        .expect("official api.openai.com uses strict compat");
    assert!(official.profile.compat.supports_developer_role);
    assert!(official.profile.compat.supports_store);

    // 3. `OMS_MODEL=openai-codex/...` (or `codex/...`) without `OMS_OPENAI_API` routes to
    //    `CodexResponses` on `https://chatgpt.com/backend-api/codex/responses`.
    for spec in ["openai-codex/gpt-5.4", "codex/gpt-5.4:medium"] {
        let codex =
            load_live_model_from_agent_dir_with_env(
                empty_dir.path(),
                None,
                None,
                |var| match var {
                    "OPENAI_API_KEY" => Some("eyJ.codex-env-token-0123456789.sig".to_owned()),
                    "OMS_MODEL" => Some(spec.to_owned()),
                    _ => None,
                },
            )
            .expect("openai-codex env selector infers CodexResponses");
        assert_eq!(codex.profile.api_kind, OpenAiApiKind::CodexResponses);
        assert_eq!(
            codex.profile.endpoint_url,
            "https://chatgpt.com/backend-api/codex/responses"
        );
    }
}
