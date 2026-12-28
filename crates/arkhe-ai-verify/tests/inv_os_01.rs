//! INV-OS-01: Assinatura inválida bloqueia antes da execução.

use arkhe_ai_verify::formats::portable::golden_vectors::{
    build_keras_hdf5, build_keras_zip, build_mlmodel_v4, build_raw_pickle_v2, build_rvqs_v1,
    build_stored_zip, build_tflite_v3,
};
use arkhe_ai_verify::formats::portable::{
    KerasHeaderParser, MlModelHeaderParser, RvqsHeaderParser, TfliteHeaderParser,
};
use arkhe_ai_verify::formats::{
    pytorch_lightning, tfgraph, tokenizers, PortableHeaderParser, VerifyError,
};
use arkhe_ai_verify::{verify_artifact, ArkheStatus, TrustAnchor, MAX_PORTABLE_ARTIFACT_BYTES};

#[tokio::test]
async fn inv_os_01_bundle_ausente_produz_nonexistent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.safetensors");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2u64.to_le_bytes());
    bytes.extend_from_slice(b"{}");
    std::fs::write(&path, &bytes).unwrap();

    let r = verify_artifact(&path, None, &TrustAnchor::default())
        .await
        .unwrap();

    assert_eq!(r.gates[2].status, ArkheStatus::Nonexistent);
    assert_ne!(r.gates[2].status, ArkheStatus::Verified);
}

#[tokio::test]
async fn inv_os_01_validates_portable_headers_and_blocks_pickle() {
    let dir = tempfile::tempdir().unwrap();
    let anchor = TrustAnchor::default();

    // 1. Vetores dourados válidos: .rvqs (64B + SHA-256), .tflite (TFL3), .keras (ZIP e HDF5), .mlmodel
    let valid_cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "quantized.rvqs",
            build_rvqs_v1(b"arkhe-chain-golden-rvqs-v1"),
        ),
        ("edge.tflite", build_tflite_v3()),
        ("net_zip.keras", build_keras_zip()),
        ("net_h5.keras", build_keras_hdf5()),
        ("vision.mlmodel", build_mlmodel_v4()),
    ];

    for (filename, bytes) in &valid_cases {
        let path = dir.path().join(filename);
        std::fs::write(&path, bytes).unwrap();

        let res = verify_artifact(&path, None, &anchor).await.unwrap();
        assert_eq!(
            res.gates[0].status,
            ArkheStatus::Verified,
            "gate 0 deve aprovar extensão portátil válida para {filename}"
        );
        assert_eq!(
            res.gates[1].status,
            ArkheStatus::Verified,
            "gate 1 deve aprovar cabeçalho estrutural para {filename}"
        );
        assert_eq!(res.gates[2].status, ArkheStatus::Nonexistent);
        assert_eq!(res.status, ArkheStatus::Partial);
    }

    // Valida diretamente o contrato PortableHeaderParser nos 4 parsers.
    assert!(RvqsHeaderParser.parse_header(&valid_cases[0].1).is_ok());
    assert!(TfliteHeaderParser.parse_header(&valid_cases[1].1).is_ok());
    assert!(KerasHeaderParser.parse_header(&valid_cases[2].1).is_ok());
    assert!(MlModelHeaderParser.parse_header(&valid_cases[4].1).is_ok());

    // 2. .rvqs com SHA-256 adulterado deve falhar no parser (ChecksumMismatch) e bloquear no Gate 1 (fail-closed).
    let mut tampered_rvqs = build_rvqs_v1(b"arkhe-chain-golden-rvqs-v1");
    let last_idx = tampered_rvqs.len() - 1;
    tampered_rvqs[last_idx] ^= 0x01;
    assert_eq!(
        RvqsHeaderParser.parse_header(&tampered_rvqs),
        Err(VerifyError::ChecksumMismatch)
    );
    let tampered_path = dir.path().join("tampered.rvqs");
    std::fs::write(&tampered_path, &tampered_rvqs).unwrap();
    let tampered_res = verify_artifact(&tampered_path, None, &anchor)
        .await
        .unwrap();
    assert_eq!(tampered_res.gates[1].status, ArkheStatus::Blocked);
    assert_eq!(tampered_res.status, ArkheStatus::Blocked);

    // 3. Bloqueio fail-closed de pickle bruto em .ckpt (pytorch_lightning) e .pkl.
    let raw_pickle = build_raw_pickle_v2();
    let ckpt_path = dir.path().join("legacy.ckpt");
    std::fs::write(&ckpt_path, &raw_pickle).unwrap();
    assert_eq!(
        pytorch_lightning::parse(&ckpt_path),
        Err(VerifyError::ForbiddenPickle)
    );
    let ckpt_res = verify_artifact(&ckpt_path, None, &anchor).await.unwrap();
    assert_eq!(ckpt_res.gates[0].status, ArkheStatus::Blocked);
    assert_eq!(ckpt_res.status, ArkheStatus::Blocked);

    let pkl_path = dir.path().join("payload.pkl");
    std::fs::write(&pkl_path, &raw_pickle).unwrap();
    let pkl_res = verify_artifact(&pkl_path, None, &anchor).await.unwrap();
    assert_eq!(pkl_res.gates[0].status, ArkheStatus::Blocked);
    assert_eq!(pkl_res.status, ArkheStatus::Blocked);

    // 4. Bloqueio fail-closed de .keras ZIP contendo entrada .pkl embutida.
    let evil_keras = build_stored_zip(&[("config.json", b"{}"), ("archive/data.pkl", &raw_pickle)]);
    let evil_keras_path = dir.path().join("poisoned.keras");
    std::fs::write(&evil_keras_path, &evil_keras).unwrap();
    let evil_keras_res = verify_artifact(&evil_keras_path, None, &anchor)
        .await
        .unwrap();
    assert_eq!(evil_keras_res.gates[1].status, ArkheStatus::Blocked);
    assert_eq!(evil_keras_res.status, ArkheStatus::Blocked);
}

#[tokio::test]
async fn inv_os_01_rejects_pickle_extension_and_disguised_magic_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let anchor = TrustAnchor::default();

    // 1. Extensões .pkl e .pickle devem ser bloqueadas fail-closed mesmo com conteúdo aparentemente benigno.
    for ext in ["model.pkl", "weights.pickle"] {
        let pkl_path = dir.path().join(ext);
        std::fs::write(&pkl_path, b"{\"benign\": true}").unwrap();

        let res = verify_artifact(&pkl_path, None, &anchor).await;
        if let Ok(r) = res {
            assert_eq!(
                r.status,
                ArkheStatus::Blocked,
                "esperava Blocked para {ext}"
            );
            assert_eq!(r.gates[0].status, ArkheStatus::Blocked);
            assert_eq!(r.gates[2].status, ArkheStatus::Nonexistent);
            assert_eq!(r.gates[3].status, ArkheStatus::Nonexistent);
        }
    }

    // 2. Payload pickle protocolo 2 (\x80\x02\x8a\x0a) disfarçado como .safetensors deve ser bloqueado.
    let disguised_st_proto2 = dir.path().join("disguised_v2.safetensors");
    std::fs::write(&disguised_st_proto2, b"\x80\x02\x8a\x0a\x00\x00\x00\x00{}").unwrap();
    let r_st_v2 = verify_artifact(&disguised_st_proto2, None, &anchor)
        .await
        .unwrap();
    assert_eq!(r_st_v2.status, ArkheStatus::Blocked);
    assert_eq!(r_st_v2.gates[1].status, ArkheStatus::Blocked);

    // 3. Payload pickle protocolo 4 (\x80\x04\x95) disfarçado como .safetensors deve ser bloqueado.
    let disguised_st_proto4 = dir.path().join("disguised_v4.safetensors");
    std::fs::write(
        &disguised_st_proto4,
        b"\x80\x04\x95\x0a\x00\x00\x00\x00\x00\x00\x00}\x94.",
    )
    .unwrap();
    let r_st_v4 = verify_artifact(&disguised_st_proto4, None, &anchor)
        .await
        .unwrap();
    assert_eq!(r_st_v4.status, ArkheStatus::Blocked);
    assert_eq!(r_st_v4.gates[1].status, ArkheStatus::Blocked);

    // 4. Payload pickle disfarçado como .ckpt deve falhar em pytorch_lightning::parse com ForbiddenPickle e bloquear em verify_artifact.
    for (name, payload) in [
        ("checkpoint_v2.ckpt", b"\x80\x02\x8a\x0a\x00\x00".as_slice()),
        ("checkpoint_v4.ckpt", b"\x80\x04\x95\x00\x00\x00".as_slice()),
        ("checkpoint_v0.ckpt", b"cos\nsystem\n(S'id'\ntR.".as_slice()),
    ] {
        let ckpt_path = dir.path().join(name);
        std::fs::write(&ckpt_path, payload).unwrap();

        assert_eq!(
            pytorch_lightning::parse(&ckpt_path),
            Err(VerifyError::ForbiddenPickle),
            "pytorch_lightning::parse deve rejeitar {name} com ForbiddenPickle"
        );

        let r_ckpt = verify_artifact(&ckpt_path, None, &anchor).await.unwrap();
        assert_eq!(r_ckpt.status, ArkheStatus::Blocked);
    }

    // 5. Conteúdo .safetensors corrompido (cabeçalho truncado) e assinatura inválida devem bloquear fail-closed.
    let corrupt_st = dir.path().join("corrupt.safetensors");
    std::fs::write(&corrupt_st, b"short").unwrap();
    let r_corrupt = verify_artifact(&corrupt_st, None, &anchor).await.unwrap();
    assert_eq!(r_corrupt.status, ArkheStatus::Blocked);
    assert_eq!(r_corrupt.gates[1].status, ArkheStatus::Blocked);

    let valid_st = dir.path().join("signed.safetensors");
    let mut valid_bytes = Vec::new();
    valid_bytes.extend_from_slice(&2u64.to_le_bytes());
    valid_bytes.extend_from_slice(b"{}");
    std::fs::write(&valid_st, &valid_bytes).unwrap();
    let r_bad_sig = verify_artifact(&valid_st, Some(b"forged-sig"), &anchor)
        .await
        .unwrap();
    assert_eq!(r_bad_sig.status, ArkheStatus::Blocked);
    assert_eq!(r_bad_sig.gates[2].status, ArkheStatus::Blocked);
}

#[tokio::test]
async fn verify_artifact_rejects_oversized_portable_and_tokenizer_files() {
    let dir = tempfile::tempdir().unwrap();
    let anchor = TrustAnchor::default();
    let oversized_len = MAX_PORTABLE_ARTIFACT_BYTES + 1024;

    // 1. Modelo portátil (.tflite) acima de MAX_PORTABLE_ARTIFACT_BYTES deve bloquear fail-closed no Gate 1.
    let mut oversized_tflite = build_tflite_v3();
    oversized_tflite.resize(oversized_len, 0u8);
    let tflite_path = dir.path().join("oversized.tflite");
    std::fs::write(&tflite_path, &oversized_tflite).unwrap();
    let tflite_res = verify_artifact(&tflite_path, None, &anchor).await.unwrap();
    assert_eq!(
        tflite_res.status,
        ArkheStatus::Blocked,
        "artefato .tflite acima do limite deve ser bloqueado fail-closed"
    );
    assert_eq!(tflite_res.gates[1].status, ArkheStatus::Blocked);

    // 2. Tokenizer portátil (vocab.json) acima de MAX_PORTABLE_ARTIFACT_BYTES deve bloquear fail-closed no Gate 1.
    let mut oversized_vocab = br#"{"a":0}"#.to_vec();
    oversized_vocab.resize(oversized_len, b' ');
    let vocab_path = dir.path().join("vocab.json");
    std::fs::write(&vocab_path, &oversized_vocab).unwrap();
    let vocab_res = verify_artifact(&vocab_path, None, &anchor).await.unwrap();
    assert_eq!(
        vocab_res.status,
        ArkheStatus::Blocked,
        "vocab.json acima do limite deve ser bloqueado fail-closed"
    );
    assert_eq!(vocab_res.gates[1].status, ArkheStatus::Blocked);

    // 3. tfgraph::parse deve limitar a leitura em memória sem alocar o arquivo inteiro.
    let mut oversized_pb = vec![0x0a, 0x01, 0x02, 0x03];
    oversized_pb.resize(oversized_len, 0u8);
    let pb_path = dir.path().join("oversized_graph.pb");
    std::fs::write(&pb_path, &oversized_pb).unwrap();
    let pb_header = tfgraph::parse(&pb_path)
        .expect("tfgraph::parse deve validar cabeçalho com leitura limitada");
    assert!(
        pb_header.metadata_bytes < oversized_len
            && pb_header.metadata_bytes <= MAX_PORTABLE_ARTIFACT_BYTES,
        "tfgraph::parse não deve ler o arquivo inteiro em memória (lidos: {} bytes)",
        pb_header.metadata_bytes
    );

    // 4. tokenizers::parse deve limitar a leitura em memória sem alocar o arquivo inteiro.
    let mut oversized_tokenizer = br#"{"version":"1.0"}"#.to_vec();
    oversized_tokenizer.resize(oversized_len, b' ');
    let tok_path = dir.path().join("tokenizer.json");
    std::fs::write(&tok_path, &oversized_tokenizer).unwrap();
    let tok_header = tokenizers::parse(&tok_path)
        .expect("tokenizers::parse deve validar cabeçalho com leitura limitada");
    assert!(
        tok_header.metadata_bytes < oversized_len
            && tok_header.metadata_bytes <= MAX_PORTABLE_ARTIFACT_BYTES,
        "tokenizers::parse não deve ler o arquivo inteiro em memória (lidos: {} bytes)",
        tok_header.metadata_bytes
    );
}
