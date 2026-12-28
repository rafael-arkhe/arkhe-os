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
    MAX_HEADER_INSPECT_BYTES, MAX_PORTABLE_ARTIFACT_BYTES,
};
use arkhe_ai_verify::{verify_artifact, ArkheStatus, TrustAnchor};
use std::io::Write;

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
async fn verify_artifact_and_parsers_reject_oversized_inputs_without_unbounded_read() {
    let dir = tempfile::tempdir().unwrap();
    let anchor = TrustAnchor::default();

    // 1. Arquivo esparso .tflite acima de MAX_PORTABLE_ARTIFACT_BYTES com prefixo TFL3 válido.
    // Sem o teto de leitura limitada, verify_artifact e TfliteHeaderParser::parse_path leriam
    // todo o arquivo e aceitariam o cabeçalho em vez de falhar fechado.
    let oversized_tflite = dir.path().join("oversized.tflite");
    {
        let mut f = std::fs::File::create(&oversized_tflite).unwrap();
        f.write_all(&build_tflite_v3()).unwrap();
        f.set_len((MAX_PORTABLE_ARTIFACT_BYTES as u64) + 1).unwrap();
    }

    let res_tflite = verify_artifact(&oversized_tflite, None, &anchor)
        .await
        .expect("verify_artifact deve retornar Blocked para artefato portátil acima do teto");
    assert_eq!(res_tflite.status, ArkheStatus::Blocked);
    assert_eq!(res_tflite.gates[1].status, ArkheStatus::Blocked);

    assert_eq!(
        TfliteHeaderParser.parse_path(&oversized_tflite),
        Err(VerifyError::OutOfBounds),
        "PortableHeaderParser::parse_path deve rejeitar artefato acima de MAX_PORTABLE_ARTIFACT_BYTES"
    );

    // 2. Arquivo esparso .rvqs acima de MAX_PORTABLE_ARTIFACT_BYTES deve bloquear no Gate 1.
    let oversized_rvqs = dir.path().join("oversized.rvqs");
    {
        let mut f = std::fs::File::create(&oversized_rvqs).unwrap();
        f.write_all(&build_rvqs_v1(b"prefix")).unwrap();
        f.set_len((MAX_PORTABLE_ARTIFACT_BYTES as u64) + 1).unwrap();
    }
    let res_rvqs = verify_artifact(&oversized_rvqs, None, &anchor)
        .await
        .expect("verify_artifact deve retornar Blocked para .rvqs acima do teto");
    assert_eq!(res_rvqs.status, ArkheStatus::Blocked);
    assert_eq!(res_rvqs.gates[1].status, ArkheStatus::Blocked);

    // 2b. Tokenizer portátil (vocab.json) acima de MAX_PORTABLE_ARTIFACT_BYTES deve bloquear no Gate 1.
    let oversized_vocab = dir.path().join("vocab.json");
    {
        let mut f = std::fs::File::create(&oversized_vocab).unwrap();
        f.write_all(br#"{"a":0}"#).unwrap();
        f.set_len((MAX_PORTABLE_ARTIFACT_BYTES as u64) + 1).unwrap();
    }
    let res_vocab = verify_artifact(&oversized_vocab, None, &anchor)
        .await
        .expect("verify_artifact deve retornar Blocked para vocab.json acima do teto");
    assert_eq!(res_vocab.status, ArkheStatus::Blocked);
    assert_eq!(res_vocab.gates[1].status, ArkheStatus::Blocked);

    // 3. Arquivo esparso tfgraph acima de MAX_HEADER_INSPECT_BYTES com tag GraphDef válida (0x0a).
    let oversized_tf = dir.path().join("oversized.pb");
    {
        let mut f = std::fs::File::create(&oversized_tf).unwrap();
        f.write_all(&[0x0a, 0x01, 0x02, 0x03]).unwrap();
        f.set_len((MAX_HEADER_INSPECT_BYTES as u64) + 1).unwrap();
    }
    assert_eq!(
        tfgraph::parse(&oversized_tf),
        Err(VerifyError::OutOfBounds),
        "tfgraph::parse deve rejeitar arquivo acima de MAX_HEADER_INSPECT_BYTES"
    );

    // 4. Arquivo esparso tokenizers acima de MAX_HEADER_INSPECT_BYTES com prefixo JSON válido.
    let oversized_tok = dir.path().join("tokenizer.json");
    {
        let mut f = std::fs::File::create(&oversized_tok).unwrap();
        f.write_all(b"{\"version\":\"1.0\"}").unwrap();
        f.set_len((MAX_HEADER_INSPECT_BYTES as u64) + 1).unwrap();
    }
    assert_eq!(
        tokenizers::parse(&oversized_tok),
        Err(VerifyError::OutOfBounds),
        "tokenizers::parse deve rejeitar arquivo acima de MAX_HEADER_INSPECT_BYTES"
    );

    // 5. Arquivos ausentes devem mapear diretamente para FileNotFound sem TOCTOU.
    let missing = dir.path().join("nao_existe.tflite");
    assert_eq!(
        TfliteHeaderParser.parse_path(&missing),
        Err(VerifyError::FileNotFound)
    );
    assert_eq!(tfgraph::parse(&missing), Err(VerifyError::FileNotFound));
    assert_eq!(tokenizers::parse(&missing), Err(VerifyError::FileNotFound));
}
