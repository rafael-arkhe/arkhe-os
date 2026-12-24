//! INV-OS-01: Assinatura inválida bloqueia antes da execução.

use arkhe_ai_verify::formats::portable::golden_vectors::{
    build_keras_hdf5, build_keras_zip, build_mlmodel_v4, build_raw_pickle_v2, build_rvqs_v1,
    build_stored_zip, build_tflite_v3,
};
use arkhe_ai_verify::formats::portable::{
    KerasHeaderParser, MlModelHeaderParser, RvqsHeaderParser, TfliteHeaderParser,
};
use arkhe_ai_verify::formats::{pytorch_lightning, PortableHeaderParser, VerifyError};
use arkhe_ai_verify::{verify_artifact, ArkheStatus, TrustAnchor};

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

    // 2. .rvqs com SHA-256 adulterado deve falhar no Gate 1 (fail-closed).
    let mut tampered_rvqs = build_rvqs_v1(b"arkhe-chain-golden-rvqs-v1");
    let last_idx = tampered_rvqs.len() - 1;
    tampered_rvqs[last_idx] ^= 0x01;
    let tampered_path = dir.path().join("tampered.rvqs");
    std::fs::write(&tampered_path, &tampered_rvqs).unwrap();
    let tampered_res = verify_artifact(&tampered_path, None, &anchor)
        .await
        .unwrap();
    assert_eq!(tampered_res.gates[1].status, ArkheStatus::Failed);
    assert_eq!(tampered_res.status, ArkheStatus::Failed);

    // 3. Bloqueio fail-closed de pickle bruto em .ckpt (pytorch_lightning) e .pkl.
    let raw_pickle = build_raw_pickle_v2();
    let ckpt_path = dir.path().join("legacy.ckpt");
    std::fs::write(&ckpt_path, &raw_pickle).unwrap();
    assert_eq!(
        pytorch_lightning::parse(&ckpt_path),
        Err(VerifyError::ForbiddenPickle)
    );
    let ckpt_res = verify_artifact(&ckpt_path, None, &anchor).await.unwrap();
    assert_eq!(ckpt_res.gates[1].status, ArkheStatus::Blocked);
    assert_eq!(ckpt_res.status, ArkheStatus::Blocked);

    let pkl_path = dir.path().join("payload.pkl");
    std::fs::write(&pkl_path, &raw_pickle).unwrap();
    let pkl_res = verify_artifact(&pkl_path, None, &anchor).await.unwrap();
    assert_eq!(pkl_res.gates[0].status, ArkheStatus::Blocked);
    assert_eq!(pkl_res.gates[1].status, ArkheStatus::Blocked);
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
