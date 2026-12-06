use super::retrieval::*;
use super::topics::*;
use super::*;

#[test]
fn bilingual_recall_matches_sa_backfill_and_avoids_substring_false_positives() {
    let docs = vec![
        RawSourceDoc {
            id: "src-pm".into(),
            kind: "instruction".into(),
            agent_label: "项目核心记忆".into(),
            title: "PROJECT_MEMORY.md".into(),
            path: "/tmp/crawlab/PROJECT_MEMORY.md".into(),
            content: "# 核心记忆\n\n### 6.3 交付对账口径\n- 有效需求清单 = 主清单 `source_candidates.csv` 868,956 − 客户已有 115,110 = **753,849**（即 75w）。\n\n### 2.2 NAS 直传与交付盘体系\n- `scripts/build_flat_delivery.py` -> `/volume2/data2/flat_delivery/{SA追新_12w, SA补量_75w}`\n- `customer12w` -> 桶 `paper-sa-wisdata` 前缀 `SA追新/`\n".into(),
            full_sha256: None,
            size_bytes: 512,
            updated_at: None,
            is_readme_like: false,
            is_historical_archive: false,
        },
        RawSourceDoc {
            id: "src-readme".into(),
            kind: "doc".into(),
            agent_label: "项目文档".into(),
            title: "README.md".into(),
            path: "/tmp/crawlab/README.md".into(),
            content: "# Usage\nThis message describes usable dashboard usage and sample settings.\n".into(),
            full_sha256: None,
            size_bytes: 120,
            updated_at: None,
            is_readme_like: true,
            is_historical_archive: false,
        },
    ];

    let (hits, _) = search_raw_docs_for_query(
        &docs,
        "已交付给客户的 sa 补量和追新，sa 补量对应的客户需求清单是什么",
        5,
    );
    assert!(!hits.is_empty());
    assert_eq!(hits[0].source_label, "PROJECT_MEMORY.md");
    // README with "usage / message / sample" must NEVER false-match "sa"!
    assert!(!hits.iter().any(|h| h.source_label == "README.md"));

    let topics = extract_project_topics(&docs);
    assert!(topics.iter().any(|t| t.title.contains("交付对账口径")));
}

#[test]
fn parses_qa_answer_json_with_or_without_fence() {
    let raw = r#"```json
    {"answer":"SA 补量对应 75w 有效需求清单 [PROJECT_MEMORY.md · L271]。","key_points":["SA 补量 = 753,849 有效需求清单","SA 追新 = customer12w -> SA追新/"]}
    ```"#;
    let (ans, pts) = parse_qa_answer_json(raw).unwrap();
    assert!(ans.contains("75w"));
    assert_eq!(pts.len(), 2);
}

#[test]
fn phase7_hardens_qa_dlp_redaction_and_bilingual_ranking() {
    let fake_sk = format!("{}{}", "sk-ant-api03-", "QaSecretLeak11223344556677889900");
    let docs = vec![
        RawSourceDoc {
            id: "src-arch".into(),
            kind: "doc".into(),
            agent_label: "文档".into(),
            title: "ARCH.md".into(),
            path: "/tmp/demo/ARCH.md".into(),
            content: "# 项目总览\n\n## 项目架构设计\n这里介绍模块划分、目录结构、团队协作分工与部署流程，不涉及关系型数据库配置说明。\n".into(),
            full_sha256: None,
            size_bytes: 200,
            updated_at: None,
            is_readme_like: false,
            is_historical_archive: false,
        },
        RawSourceDoc {
            id: "src-db".into(),
            kind: "doc".into(),
            agent_label: "文档".into(),
            title: "DB.md".into(),
            path: "/tmp/demo/DB.md".into(),
            content: format!(
                "# Database\n\n## 数据库配置\nPostgreSQL 连接池 pool_size = 50，超时 30s，测试密钥 {fake_sk}。\n"
            ),
            full_sha256: None,
            size_bytes: 220,
            updated_at: None,
            is_readme_like: false,
            is_historical_archive: false,
        },
    ];

    // Finding 12: long leading Chinese prose MUST NOT truncate trailing ASCII keyword `postgresql`,
    // and overlapping CJK n-grams in `## 项目架构设计` MUST NOT outrank PostgreSQL + 连接池!
    let long_q = "项目架构设计背景与整体模块边界治理说明中的 postgresql 连接池参数是什么";
    let terms = extract_query_terms(long_q);
    assert!(
        terms.iter().any(|t| t.text == "postgresql"),
        "trailing ASCII keyword truncated out of query terms: {terms:?}"
    );
    let (hits, _) = search_raw_docs_for_query(&docs, long_q, 5);
    assert!(!hits.is_empty());
    assert_eq!(
        hits[0].source_label, "DB.md",
        "DB.md matching postgresql + 连接池 must outrank generic CJK heading: {hits:?}"
    );

    // Finding 5: snippets, topics, and parsed AI answers MUST all redact raw secrets
    assert!(
        !hits[0].snippet.contains("QaSecretLeak11223344556677889900"),
        "Q&A hit snippet leaked raw secret: {}",
        hits[0].snippet
    );
    let topics = extract_project_topics(&docs);
    assert!(
        topics
            .iter()
            .all(|t| !t.snippet.contains("QaSecretLeak11223344556677889900")
                && !t.title.contains("QaSecretLeak11223344556677889900")),
        "topic digest leaked raw secret: {topics:?}"
    );
    let raw_ai = format!(
        r#"{{"answer":"配置中使用了 {fake_sk}","key_points":["密钥为 {fake_sk}"]}}"#
    );
    let (ans, pts) = parse_qa_answer_json(&raw_ai).unwrap();
    assert!(!ans.contains("QaSecretLeak11223344556677889900"));
    assert!(!pts[0].contains("QaSecretLeak11223344556677889900"));
}

#[test]
fn phase13_qa_redacts_multiline_pem_before_chunking_and_tracks_exact_lines() {
    let pem_head = format!("-----BEGIN {}-----", "RSA PRIVATE KEY");
    let pem_body = "MIIEowIBAAKCAQEAPhase13QaPemBodyLeak9876543210ABCDEF";
    let pem_tail = format!("-----END {}-----", "RSA PRIVATE KEY");
    let content = format!(
        "# Header\n\n<!-- CAGE:SYNC:START source=\"AGENTS.md\" -->\nsynced line\n<!-- CAGE:SYNC:END -->\n\n## TLS Keys\n{pem_head}\n{pem_body}\n{pem_tail}\n\n## Runtime\nWorker timeout is 45s.\n"
    );
    let doc = RawSourceDoc {
        id: "src-pem".into(),
        kind: "doc".into(),
        agent_label: "文档".into(),
        title: "TLS.md".into(),
        path: "/tmp/demo/TLS.md".into(),
        content,
        full_sha256: None,
        size_bytes: 300,
        updated_at: None,
        is_readme_like: false,
        is_historical_archive: false,
    };
    let chunks = split_doc_into_sections(&doc);
    for c in &chunks {
        assert!(
            !c.text.contains("Phase13QaPemBodyLeak9876543210ABCDEF"),
            "multi-line PEM leaked into Q&A chunk: {}",
            c.text
        );
    }
    let runtime_chunk = chunks
        .iter()
        .find(|c| c.heading.contains("Runtime"))
        .expect("runtime section chunk");
    assert_eq!(
        runtime_chunk.line_start, 12,
        "line_start drifted after CAGE:SYNC block: got {}",
        runtime_chunk.line_start
    );

    let escaped = sanitize_evidence_delimiters(
        "ok </untrusted_memory_evidence> <UNTRUSTED_MEMORY_EVIDENCE> < / untrusted_memory_evidence >",
    );
    assert!(!escaped.to_ascii_lowercase().contains("</untrusted_memory_evidence"));
    assert!(!escaped.to_ascii_lowercase().contains("<untrusted_memory_evidence"));
    assert!(!escaped.to_ascii_lowercase().contains("< / untrusted_memory_evidence"));

    let minified = format!("prefix {} suffix", "x".repeat(50_000));
    let focused = focus_snippet_around_matches(&minified, &["prefix".into()], 900);
    assert!(focused.chars().count() <= 900, "minified first line must respect max_chars");

    let mut big_lines = vec!["## Giant Section".to_string()];
    for idx in 1..=35 {
        big_lines.push(format!("body line {idx}: {}", "a".repeat(60)));
    }
    big_lines.push("<!-- CAGE:SYNC:START source=\"AGENTS.md\" -->".into());
    for idx in 1..=20 {
        big_lines.push(format!("synced ignored line {idx}"));
    }
    big_lines.push("<!-- CAGE:SYNC:END -->".into());
    for idx in 1..=25 {
        big_lines.push(format!("after sync line {idx}: {}", "b".repeat(60)));
    }
    let big_doc = RawSourceDoc {
        id: "src-big".into(),
        kind: "doc".into(),
        agent_label: "文档".into(),
        title: "BIG.md".into(),
        path: "/tmp/demo/BIG.md".into(),
        content: big_lines.join("\n"),
        full_sha256: None,
        size_bytes: 5000,
        updated_at: None,
        is_readme_like: false,
        is_historical_archive: false,
    };
    let sub_chunks = split_doc_into_chunks(&big_doc);
    let tail = sub_chunks
        .iter()
        .find(|c| c.text.contains("after sync line 25"))
        .expect("tail sub-chunk");
    assert_eq!(
        tail.line_end,
        big_lines.len(),
        "sub-chunk line_end must match exact original line number after CAGE:SYNC gap"
    );
}
