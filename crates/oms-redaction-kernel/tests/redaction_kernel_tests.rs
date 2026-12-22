use oms_redaction_kernel::{
    LiteralRule, RedactionKernelError, VerifiedLiteralRedactor, VerifiedMultiLiteralRedactor,
    redact_multi_whole_exec, redact_whole_exec,
};

#[test]
fn single_rejects_empty_and_overlong_patterns() {
    assert_eq!(
        VerifiedLiteralRedactor::new(vec![], b"[X]".to_vec(), 16).err(),
        Some(RedactionKernelError::EmptyPattern)
    );
    assert_eq!(
        VerifiedLiteralRedactor::new(b"abc".to_vec(), b"[X]".to_vec(), 0).err(),
        Some(RedactionKernelError::InvalidMaxPatternLen)
    );
    assert_eq!(
        VerifiedLiteralRedactor::new(b"abcdef".to_vec(), b"[X]".to_vec(), 5).err(),
        Some(RedactionKernelError::PatternTooLong)
    );
    assert_eq!(
        redact_whole_exec(b"", b"[X]", b"hello"),
        Err(RedactionKernelError::EmptyPattern)
    );
}

#[test]
fn single_split_secret_across_two_chunks_matches_whole() {
    let pat = b"sk-live-9999".to_vec();
    let rep = b"[REDACTED]".to_vec();
    let input = b"prefix sk-live-9999 suffix";

    let whole = redact_whole_exec(&pat, &rep, input).unwrap();
    assert_eq!(whole, b"prefix [REDACTED] suffix");

    // Exhaustively test EVERY single 2-chunk split point!
    for split in 0..=input.len() {
        let mut r = VerifiedLiteralRedactor::new(pat.clone(), rep.clone(), 64).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&r.push_chunk(&input[..split]));
        assert!(r.buffered_len() < pat.len());
        assert!(r.buffered_len() <= r.max_holdback_bytes());
        out.extend_from_slice(&r.push_chunk(&input[split..]));
        assert!(r.buffered_len() < pat.len());
        out.extend_from_slice(&r.finish());
        assert_eq!(out, whole, "mismatch at split={split}");
    }
}

#[test]
fn single_byte_by_byte_and_overlapping_prefix_redaction() {
    // Pattern with internal self-overlap ("ababc") tests prefix holdback & partial-match rollback!
    let pat = b"ababc".to_vec();
    let rep = b"[SEC]".to_vec();
    let input = b"zzabababczzababababcabab";

    let whole = redact_whole_exec(&pat, &rep, input).unwrap();
    assert_eq!(whole, b"zzab[SEC]zzabab[SEC]abab");

    // Stream byte-by-byte, checking prefix-safety & bounded holdback after EVERY byte!
    let mut r = VerifiedLiteralRedactor::new(pat.clone(), rep.clone(), 16).unwrap();
    let mut emitted = Vec::new();
    for (idx, &b) in input.iter().enumerate() {
        let chunk_out = r.push_chunk(&[b]);
        emitted.extend_from_slice(&chunk_out);
        assert!(
            r.buffered_len() < pat.len(),
            "holdback {} exceeded {} at byte {}",
            r.buffered_len(),
            pat.len() - 1,
            idx
        );
        // Prefix safety check against multiple adversarial suffixes!
        for suffix in [b"".as_slice(), b"c", b"abc", b"ababc", b"zzzz"] {
            let mut full_in = input[..=idx].to_vec();
            full_in.extend_from_slice(suffix);
            let expected_full = redact_whole_exec(&pat, &rep, &full_in).unwrap();
            assert!(
                expected_full.starts_with(&emitted),
                "prefix safety violated at idx={idx}, suffix={suffix:?}"
            );
        }
        // Emitted bytes never contain unredacted pattern
        assert!(
            !emitted.windows(pat.len()).any(|w| w == pat.as_slice()),
            "unredacted pattern leaked at idx={idx}"
        );
    }
    emitted.extend_from_slice(&r.finish());
    assert_eq!(emitted, whole);
}

#[test]
fn single_adjacent_occurrences_and_trailing_partial_prefix_at_eof() {
    let pat = b"TOKEN".to_vec();
    let rep = b"<R>".to_vec();
    let input = b"TOKENTOKENTOK";

    let whole = redact_whole_exec(&pat, &rep, input).unwrap();
    assert_eq!(whole, b"<R><R>TOK");

    let mut r = VerifiedLiteralRedactor::new(pat, rep, 8).unwrap();
    let mut out = r.push_chunk(b"TOKE");
    assert_eq!(out, b"");
    assert_eq!(r.buffered_len(), 4);
    out.extend_from_slice(&r.push_chunk(b"NTO"));
    assert_eq!(out, b"<R>");
    assert_eq!(r.buffered_len(), 2);
    out.extend_from_slice(&r.push_chunk(b"KENTOK"));
    assert_eq!(out, b"<R><R>");
    assert_eq!(r.buffered_len(), 3);
    out.extend_from_slice(&r.finish());
    assert_eq!(out, whole);
}

#[test]
fn multi_literal_longest_match_earliest_tiebreak_and_chunk_invariance() {
    let rules = vec![
        LiteralRule::new(b"SECRET".to_vec(), b"[SHORT]".to_vec()),
        LiteralRule::new(b"SECRET_LONG".to_vec(), b"[LONG]".to_vec()),
        LiteralRule::new(b"SECRET".to_vec(), b"[DUPLICATE_SHOULD_LOSE]".to_vec()),
        LiteralRule::new(b"API-KEY-42".to_vec(), b"[API]".to_vec()),
    ];

    let input = b"a SECRET and SECRET_LONG and SECRET_LO and API-KEY-42 tail SECRET_";
    let whole = redact_multi_whole_exec(&rules, input).unwrap();
    assert_eq!(
        whole,
        b"a [SHORT] and [LONG] and [SHORT]_LO and [API] tail [SHORT]_"
    );

    // Verify all 1-byte, 2-byte, 3-byte, 7-byte, and arbitrary 2-way splits produce identical EOF output.
    for chunk_size in [1usize, 2, 3, 5, 7, 13, 64] {
        let mut r = VerifiedMultiLiteralRedactor::new(rules.clone(), 32).unwrap();
        assert_eq!(r.max_holdback_bytes(), 10); // "SECRET_LONG".len() - 1
        let mut out = Vec::new();
        for chunk in input.chunks(chunk_size) {
            out.extend_from_slice(&r.push_chunk(chunk));
            assert!(r.buffered_len() <= r.max_holdback_bytes());
        }
        out.extend_from_slice(&r.finish());
        assert_eq!(out, whole, "chunk_size={chunk_size}");
    }

    // Empty rule set passes bytes through with 0 holdback
    let mut empty_r = VerifiedMultiLiteralRedactor::new(vec![], 16).unwrap();
    assert_eq!(empty_r.max_holdback_bytes(), 0);
    assert_eq!(empty_r.push_chunk(b"hello world"), b"hello world");
    assert_eq!(empty_r.buffered_len(), 0);
    assert_eq!(empty_r.finish(), b"");
}

#[test]
fn multi_literal_validation_errors() {
    assert_eq!(
        VerifiedMultiLiteralRedactor::new(vec![LiteralRule::new(vec![], b"[X]".to_vec())], 16,)
            .err(),
        Some(RedactionKernelError::EmptyPattern)
    );
    assert_eq!(
        VerifiedMultiLiteralRedactor::new(
            vec![LiteralRule::new(b"toolong".to_vec(), b"[X]".to_vec())],
            4,
        )
        .err(),
        Some(RedactionKernelError::PatternTooLong)
    );
    assert_eq!(
        redact_multi_whole_exec(&[LiteralRule::new(vec![], b"[X]".to_vec())], b"abc"),
        Err(RedactionKernelError::EmptyPattern)
    );
}

#[test]
fn ghost_state_is_erased_from_production_builds() {
    // The ghost copies of the input and output streams must take no space.
    assert_eq!(
        size_of::<VerifiedLiteralRedactor>(),
        3 * size_of::<Vec<u8>>() + size_of::<usize>()
    );
    assert_eq!(
        size_of::<VerifiedMultiLiteralRedactor>(),
        2 * size_of::<Vec<u8>>() + 2 * size_of::<usize>()
    );
}

#[test]
fn verified_non_vacuity_proof_witnesses_execute_cleanly() {
    oms_redaction_kernel::proof::single::verified_split_secret_non_vacuity_witness();
    oms_redaction_kernel::proof::multi::verified_multi_overlap_split_witness();
}
