//! Contrato parametrizado da malha gRPC mTLS canônica (`arkhe-federation-proto`).

use arkhe_federation_proto::ed25519_dalek::SigningKey;
use arkhe_federation_proto::{
    connect_mtls_channel, sign_host_telemetry_bundle, sign_work_intent,
    verify_host_telemetry_bundle, verify_work_intent, EvidenceQueryService,
    EvidenceQueryServiceClient, EvidenceQueryServiceServer, ExecutionReceipt, GetEvidenceRequest,
    GetEvidenceResponse, GetObjectRequest, GetObjectResponse, MtlsMaterials, ObjectKind,
    SignedHostTelemetryBundle, SubmitCognitionHandoffRequest, SubmitCognitionHandoffResponse,
    SubmitFederatedWorkRequest, SubmitFederatedWorkResponse, SubmitWorkRequest,
    SubmitWorkResponse, WorkIntent, WorkSubmissionService, WorkSubmissionServiceClient,
    WorkSubmissionServiceServer, PROTOCOL_VERSION,
};
use arkhe_federation_proto::tonic::{self, Request, Response, Status};
use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;

fn generate_mtls_pair() -> (MtlsMaterials, MtlsMaterials) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "arkhe-os-contract-ca");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let issue = |cn: &str| {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
        MtlsMaterials {
            ca_cert_pem: ca_pem.clone(),
            cert_pem: cert.pem().into_bytes(),
            key_pem: key.serialize_pem().into_bytes(),
        }
    };
    (issue("arkhe-runtime.local"), issue("arkhe-cli-tui.local"))
}

struct ContractServer {
    trusted_client_key: arkhe_federation_proto::ed25519_dalek::VerifyingKey,
}

#[tonic::async_trait]
impl WorkSubmissionService for ContractServer {
    async fn submit_work(
        &self,
        request: Request<SubmitWorkRequest>,
    ) -> Result<Response<SubmitWorkResponse>, Status> {
        let req = request.into_inner();
        if req.protocol_version != PROTOCOL_VERSION {
            return Err(Status::failed_precondition("protocol_version mismatch"));
        }
        let intent = req
            .intent
            .ok_or_else(|| Status::invalid_argument("intent missing"))?;
        verify_work_intent(&intent, &self.trusted_client_key)
            .map_err(|e| Status::unauthenticated(e.to_string()))?;
        let telemetry = req
            .telemetry_attestation
            .ok_or_else(|| Status::invalid_argument("telemetry_attestation missing"))?;
        let intent_digest: [u8; 32] = intent
            .canonical_digest
            .as_slice()
            .try_into()
            .map_err(|_| Status::invalid_argument("invalid intent digest"))?;
        verify_host_telemetry_bundle(&telemetry, &self.trusted_client_key, &intent_digest)
            .map_err(|e| Status::unauthenticated(e.to_string()))?;
        Ok(Response::new(SubmitWorkResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            receipt: Some(ExecutionReceipt {
                protocol_version: PROTOCOL_VERSION.to_string(),
                receipt_id: format!("rcpt-{}", req.capability),
                intent_digest: intent.canonical_digest,
                evidence_record_hash: vec![0xAA; 32],
                status: "COMMITTED".to_string(),
                ..Default::default()
            }),
            evidence: None,
            verdict: None,
            authenticated_actor: "arkhe-cli-tui.local".to_string(),
        }))
    }

    async fn submit_federated_work(
        &self,
        _request: Request<SubmitFederatedWorkRequest>,
    ) -> Result<Response<SubmitFederatedWorkResponse>, Status> {
        Err(Status::unimplemented("not used in contract test"))
    }

    async fn submit_cognition_handoff(
        &self,
        _request: Request<SubmitCognitionHandoffRequest>,
    ) -> Result<Response<SubmitCognitionHandoffResponse>, Status> {
        Err(Status::unimplemented("not used in contract test"))
    }
}

#[tonic::async_trait]
impl EvidenceQueryService for ContractServer {
    async fn get_evidence(
        &self,
        _request: Request<GetEvidenceRequest>,
    ) -> Result<Response<GetEvidenceResponse>, Status> {
        Ok(Response::new(GetEvidenceResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            found: true,
            envelope: None,
        }))
    }

    async fn get_object(
        &self,
        request: Request<GetObjectRequest>,
    ) -> Result<Response<GetObjectResponse>, Status> {
        let req = request.into_inner();
        Ok(Response::new(GetObjectResponse {
            protocol_version: PROTOCOL_VERSION.to_string(),
            found: true,
            kind: req.kind,
            digest: req.digest,
            payload: b"canonical-bytes".to_vec(),
        }))
    }
}

#[tokio::test]
async fn parameterized_mtls_contract_covers_capabilities_and_object_kinds() {
    let (server_mtls, client_mtls) = generate_mtls_pair();
    let client_signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = TcpListenerStream::new(listener);

    let srv = ContractServer {
        trusted_client_key: client_signing_key.verifying_key(),
    };
    let srv_tls = server_mtls.server_tls_config();
    let handle = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .tls_config(srv_tls)
            .unwrap()
            .add_service(WorkSubmissionServiceServer::new(ContractServer {
                trusted_client_key: srv.trusted_client_key,
            }))
            .add_service(EvidenceQueryServiceServer::new(srv))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    let ch = connect_mtls_channel(
        &format!("https://{addr}"),
        "localhost",
        &client_mtls,
        Duration::from_secs(5),
    )
    .await
    .expect("mTLS channel");

    let mut work_client = WorkSubmissionServiceClient::new(ch.clone());
    for capability in ["simulate", "publish", "implement", "triage"] {
        let mut intent = WorkIntent {
            protocol_version: PROTOCOL_VERSION.to_string(),
            requested_by: "arkhe-cli-tui.local".to_string(),
            intent_type: capability.to_string(),
            target_digest: vec![1u8; 32],
            parameters_digest: vec![2u8; 32],
            context_refs: vec![],
            request_identity: vec![3u8; 32],
            claimed_created_at: 1_700_000_000,
            prompt: format!("prompt-{capability}"),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_work_intent(&mut intent, &client_signing_key);

        let mut telemetry = SignedHostTelemetryBundle {
            protocol_version: PROTOCOL_VERSION.to_string(),
            intent_digest: intent.canonical_digest.clone(),
            prev_safety_e6: 900_000,
            prev_utility_e6: 850_000,
            prev_capability_e6: 800_000,
            next_safety_e6: 920_000,
            next_utility_e6: 870_000,
            next_capability_e6: 820_000,
            issued_at: 1_700_000_000,
            payload_json: "{}".to_string(),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_host_telemetry_bundle(&mut telemetry, &client_signing_key);

        let resp = work_client
            .submit_work(SubmitWorkRequest {
                protocol_version: PROTOCOL_VERSION.to_string(),
                intent: Some(intent),
                telemetry_attestation: Some(telemetry),
                capability: capability.to_string(),
                tenant_id: "default".to_string(),
            })
            .await
            .expect("submit_work ok")
            .into_inner();
        assert_eq!(resp.receipt.unwrap().receipt_id, format!("rcpt-{capability}"));
    }

    let mut ev_client = EvidenceQueryServiceClient::new(ch);
    for kind in [
        ObjectKind::WorkIntent,
        ObjectKind::WorkerExecutionRecord,
        ObjectKind::CalibrationPrediction,
        ObjectKind::CalibrationOutcome,
        ObjectKind::CalibrationReport,
    ] {
        let resp = ev_client
            .get_object(GetObjectRequest {
                protocol_version: PROTOCOL_VERSION.to_string(),
                tenant_id: "default".to_string(),
                kind: kind as i32,
                digest: vec![0xBB; 32],
            })
            .await
            .expect("get_object ok")
            .into_inner();
        assert!(resp.found);
        assert_eq!(resp.payload, b"canonical-bytes");
    }

    handle.abort();
}
