//! Suíte consumidora e de integração fail-closed para `ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1`:
//! - `docs/contracts/AOS-UCF-PROTOCOL-CATALOG-v0.1.schema.json` (JSON Schema Draft 2020-12)
//! - `docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json` (138 registros canônicos em 11 famílias)
//!
//! Valida:
//! - Esquema Draft 2020-12 fechado (`additionalProperties: false`) e cabeçalho epistêmico
//!   (`IMPLEMENTATION_NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED`, `CATALOG_SPECIFIED_DRAFT`);
//! - Exatamente 138 IDs únicos distribuídos nas 11 famílias canônicas;
//! - Exatamente 16 campos obrigatórios por registro de protocolo;
//! - 16 regras de não-colapso taxonômico (Seção 6);
//! - 5 casos IoT/Telemetria sem colapso de `IDENTITY_BINDING_RECORD` ou `AOS-CAUSALITY-001`;
//! - 3 casos de integração externa (`EXT-INT-001..003`) com presença obrigatória nesta suíte e travas `AOS-INTENT-001`;
//! - Matriz de 13 evidências `H0–H5` e cadeia `DISCOVERED -> SENT -> ACKNOWLEDGED -> OBSERVED -> VERIFIED -> FINALIZED`
//!   com `ACKNOWLEDGED != VERIFIED` e `UNCONFIRMED`;
//! - Todos os 15 requisitos universais `UCF-REQ-001..015`;
//! - Referência imutável a `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` sem redefini-los.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{json, Value};

const SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-UCF-PROTOCOL-CATALOG-v0.1.schema.json";
const CATALOG_REL_PATH: &str = "../../docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json";
const PSDL_FIXTURES_REL_PATH: &str = "../../docs/contracts/ARKHE-OS-PSDL-FIXTURES-v0.1.json";

const CORE_AUTH_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-AUTH-001.schema.json";
const CORE_EFFECT_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-EFFECT-001.schema.json";
const CORE_RECOVERY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-RECOVERY-001.schema.json";
const IDENTITY_BINDING_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/AOS-IDENTITY-BINDING-001.schema.json";
const CAUSALITY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-CAUSALITY-001.schema.json";
const PROVENANCE_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-PROVENANCE-001.schema.json";
const RISK_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json";

const EXPECTED_FAMILY_COUNTS: [(&str, usize); 11] = [
    ("UCF-NET", 25),
    ("UCF-API", 16),
    ("UCF-MSG", 13),
    ("UCF-P2P", 27),
    ("UCF-ID", 13),
    ("UCF-STO", 13),
    ("UCF-OT", 11),
    ("UCF-HPC", 7),
    ("UCF-OBS", 7),
    ("UCF-FIN", 4),
    ("UCF-TEL", 2),
];

const REQUIRED_PROTOCOL_FIELDS: [&str; 17] = [
    "protocol_id",
    "name",
    "version_profile",
    "domain",
    "layer",
    "technical_role",
    "operation_classes",
    "identity_model",
    "authority_binding",
    "finality_model",
    "failure_semantics",
    "homologation_profile",
    "dependencies",
    "known_limitations",
    "documentary_state",
    "conformance_state",
    "psd_ref",
];

const ALLOWED_OPTIONAL_PROTOCOL_FIELDS: [&str; 3] = [
    "homologation_evidence",
    "cross_layer_bindings",
    "pqc_transition_ref",
];

const HOMOLOGATION_PROMOTED_STATES: [&str; 7] = [
    "DISCOVERED",
    "TRANSPORT_VERIFIED",
    "PROTOCOL_VERIFIED",
    "IDENTITY_VERIFIED",
    "AUTHORITY_BOUND",
    "EFFECT_RECONCILED",
    "CONFORMANCE_VERIFIED",
];

const EXPECTED_H0_PROTOCOLS: [(&str, &str, &str); 138] = [
    // Onda 1 (11 protocolos)
    ("UCF-NET-001", "PSDL-T001", "TCP"),
    ("UCF-NET-002", "PSDL-T002", "UDP"),
    ("UCF-NET-003", "PSDL-T003", "QUIC"),
    ("UCF-MSG-001", "PSDL-T004", "MQTT"),
    ("UCF-MSG-006", "PSDL-T005", "NATS"),
    ("UCF-MSG-002", "PSDL-T006", "AMQP"),
    ("UCF-P2P-020", "PSDL-T007", "IBC"),
    ("UCF-ID-003", "PSDL-T008", "SPIFFE"),
    ("UCF-ID-005", "PSDL-T009", "UCAN"),
    ("UCF-P2P-001", "PSDL-T010", "libp2p"),
    ("UCF-P2P-018", "PSDL-T011", "Nostr"),
    // Onda 2 — fechamento IOT-TEL-002..005 (6 protocolos)
    ("UCF-MSG-003", "PSDL-T013", "CoAP"),
    ("UCF-OT-006", "PSDL-T014", "Matter"),
    ("UCF-OT-007", "PSDL-T015", "Thread"),
    ("UCF-OT-008", "PSDL-T016", "LoRaWAN"),
    ("UCF-OT-001", "PSDL-T017", "OPC UA"),
    ("UCF-OBS-001", "PSDL-T018", "OpenTelemetry Protocol (OTLP)"),
    // Onda 2 — inauguração das demais famílias zeradas R2–R4 (8 protocolos)
    ("UCF-OT-004", "PSDL-T019", "CAN"),
    ("UCF-OT-005", "PSDL-T020", "J1939"),
    ("UCF-API-008", "PSDL-T021", "gRPC"),
    ("UCF-FIN-002", "PSDL-T022", "ISO 20022"),
    ("UCF-HPC-002", "PSDL-T023", "RDMA"),
    ("UCF-HPC-003", "PSDL-T024", "RoCEv2"),
    ("UCF-STO-010", "PSDL-T025", "NVMe-oF"),
    ("UCF-TEL-001", "PSDL-T026", "Diameter"),
    // Onda 3 — fechamento 100% dos 17 protocolos R4 pendentes (PSDL-T027..T043)
    ("UCF-NET-011", "PSDL-T027", "BGP"),
    ("UCF-STO-001", "PSDL-T028", "SSH"),
    ("UCF-STO-007", "PSDL-T029", "RDP"),
    ("UCF-STO-008", "PSDL-T030", "VNC"),
    ("UCF-STO-009", "PSDL-T031", "iSCSI"),
    ("UCF-OT-002", "PSDL-T032", "Modbus TCP"),
    ("UCF-OT-003", "PSDL-T033", "Modbus RTU"),
    ("UCF-OT-009", "PSDL-T034", "BLE"),
    ("UCF-OT-010", "PSDL-T035", "BACnet"),
    ("UCF-OT-011", "PSDL-T036", "KNX"),
    ("UCF-HPC-004", "PSDL-T037", "iWARP"),
    ("UCF-HPC-005", "PSDL-T038", "InfiniBand"),
    ("UCF-HPC-006", "PSDL-T039", "NVLink"),
    ("UCF-HPC-007", "PSDL-T040", "CXL"),
    ("UCF-FIN-001", "PSDL-T041", "FIX"),
    ("UCF-FIN-003", "PSDL-T042", "SWIFT"),
    ("UCF-TEL-002", "PSDL-T043", "SS7"),
    // Onda 3 — fechamento 16/16 das correções taxonômicas da Seção 6 (PSDL-T044..T045)
    ("UCF-HPC-001", "PSDL-T044", "MPI"),
    ("UCF-ID-004", "PSDL-T045", "SPIRE"),
    // Onda 3 — núcleo P8 e fronteiras críticas (PSDL-T046..T052)
    ("UCF-ID-006", "PSDL-T046", "DIDComm"),
    ("UCF-P2P-007", "PSDL-T047", "Noise"),
    ("UCF-ID-012", "PSDL-T048", "X.509"),
    ("UCF-ID-001", "PSDL-T049", "OAuth 2.1"),
    ("UCF-API-011", "PSDL-T050", "WS-Security"),
    ("UCF-API-002", "PSDL-T051", "HTTPS"),
    ("UCF-API-005", "PSDL-T052", "REST"),
    // Onda 4 — fechamento 100% do plano P8 (9 protocolos: PSDL-T053..T061)
    ("UCF-API-012", "PSDL-T053", "WS-Trust"),
    ("UCF-API-013", "PSDL-T054", "WS-SecureConversation"),
    ("UCF-ID-002", "PSDL-T055", "OpenID Connect"),
    ("UCF-ID-007", "PSDL-T056", "ACME"),
    ("UCF-ID-008", "PSDL-T057", "WebAuthn"),
    ("UCF-ID-009", "PSDL-T058", "FIDO2"),
    ("UCF-ID-010", "PSDL-T059", "Kerberos"),
    ("UCF-ID-011", "PSDL-T060", "LDAP"),
    ("UCF-ID-013", "PSDL-T061", "SAML"),
    // Onda 4 — fechamento 100% da família UCF-FIN (1 protocolo: PSDL-T062)
    ("UCF-FIN-004", "PSDL-T062", "MQ"),
    // Onda 4 — núcleo R3 UCF-NET (6 protocolos: PSDL-T063..T068)
    ("UCF-NET-004", "PSDL-T063", "TLS"),
    ("UCF-NET-005", "PSDL-T064", "WireGuard"),
    ("UCF-NET-013", "PSDL-T065", "WebSocket"),
    ("UCF-NET-014", "PSDL-T066", "WebSocket Secure (WSS)"),
    ("UCF-NET-015", "PSDL-T067", "WebRTC"),
    ("UCF-NET-016", "PSDL-T068", "WebTransport"),
    // Onda 4 — núcleo R3 UCF-API (7 protocolos: PSDL-T069..T075)
    ("UCF-API-001", "PSDL-T069", "HTTP"),
    ("UCF-API-003", "PSDL-T070", "HTTP/2"),
    ("UCF-API-004", "PSDL-T071", "HTTP/3"),
    ("UCF-API-006", "PSDL-T072", "JSON-RPC"),
    ("UCF-API-009", "PSDL-T073", "GraphQL"),
    ("UCF-API-010", "PSDL-T074", "SOAP"),
    ("UCF-API-015", "PSDL-T075", "WS-AtomicTransaction"),
    // Onda 4 — núcleo R3 UCF-P2P e bridges Web3 (9 protocolos: PSDL-T076..T084)
    ("UCF-P2P-012", "PSDL-T076", "Arweave"),
    ("UCF-P2P-013", "PSDL-T077", "Swarm"),
    ("UCF-P2P-016", "PSDL-T078", "WalletConnect v2"),
    ("UCF-P2P-021", "PSDL-T079", "Chainlink CCIP"),
    ("UCF-P2P-022", "PSDL-T080", "LayerZero v2"),
    ("UCF-P2P-023", "PSDL-T081", "Wormhole"),
    ("UCF-P2P-024", "PSDL-T082", "Hyperlane"),
    ("UCF-P2P-025", "PSDL-T083", "Axelar"),
    ("UCF-P2P-026", "PSDL-T084", "Ethereum JSON-RPC"),
    // Onda 5A — fechamento 100% dos 14 protocolos R3 pendentes (PSDL-T085..T098)
    ("UCF-NET-006", "PSDL-T085", "OpenVPN"),
    ("UCF-NET-020", "PSDL-T086", "SIP"),
    ("UCF-API-007", "PSDL-T087", "XML-RPC"),
    ("UCF-API-014", "PSDL-T088", "WS-ReliableMessaging"),
    ("UCF-API-016", "PSDL-T089", "WS-BusinessActivity"),
    ("UCF-MSG-005", "PSDL-T090", "STOMP"),
    ("UCF-STO-002", "PSDL-T091", "SFTP"),
    ("UCF-STO-003", "PSDL-T092", "FTP"),
    ("UCF-STO-004", "PSDL-T093", "FTPS"),
    ("UCF-STO-005", "PSDL-T094", "SMB/CIFS"),
    ("UCF-STO-006", "PSDL-T095", "NFS"),
    ("UCF-STO-011", "PSDL-T096", "SMTP"),
    ("UCF-OBS-002", "PSDL-T097", "OpAMP"),
    ("UCF-OBS-003", "PSDL-T098", "SNMPv3"),
    // Onda 5A — fechamento 100% dos 29 protocolos R2 pendentes (PSDL-T099..T127 — 100% H-SA-I02)
    ("UCF-NET-007", "PSDL-T099", "DNS"),
    ("UCF-NET-008", "PSDL-T100", "DoH"),
    ("UCF-NET-009", "PSDL-T101", "DoT"),
    ("UCF-NET-010", "PSDL-T102", "NTP"),
    ("UCF-NET-017", "PSDL-T103", "Media over QUIC (MoQ)"),
    ("UCF-NET-018", "PSDL-T104", "RTP"),
    ("UCF-NET-019", "PSDL-T105", "SRTP"),
    ("UCF-NET-021", "PSDL-T106", "SRT"),
    ("UCF-NET-022", "PSDL-T107", "RTMP"),
    ("UCF-NET-025", "PSDL-T108", "SSE"),
    ("UCF-MSG-004", "PSDL-T109", "XMPP"),
    ("UCF-MSG-008", "PSDL-T110", "Matrix"),
    ("UCF-MSG-009", "PSDL-T111", "ActivityPub"),
    ("UCF-MSG-013", "PSDL-T112", "Gossip"),
    ("UCF-P2P-002", "PSDL-T113", "devp2p"),
    ("UCF-P2P-003", "PSDL-T114", "Kademlia"),
    ("UCF-P2P-006", "PSDL-T115", "Gossipsub"),
    ("UCF-P2P-008", "PSDL-T116", "IPFS"),
    ("UCF-P2P-009", "PSDL-T117", "Bitswap"),
    ("UCF-P2P-010", "PSDL-T118", "Hypercore"),
    ("UCF-P2P-011", "PSDL-T119", "Holepunch"),
    ("UCF-P2P-014", "PSDL-T120", "Waku"),
    ("UCF-P2P-015", "PSDL-T121", "XMTP"),
    ("UCF-P2P-017", "PSDL-T122", "Push Protocol"),
    ("UCF-P2P-019", "PSDL-T123", "Whisper (legacy)"),
    ("UCF-P2P-027", "PSDL-T124", "GraphQL / The Graph"),
    ("UCF-STO-012", "PSDL-T125", "IMAP"),
    ("UCF-STO-013", "PSDL-T126", "POP3"),
    ("UCF-OBS-004", "PSDL-T127", "Syslog RFC 5424"),
    // Onda 5 — fechamento 100% do Catálogo UCF: 12 R1 restantes (PSDL-T128..T139)
    ("UCF-MSG-007", "PSDL-T128", "Syslog RFC 5424"),
    ("UCF-MSG-010", "PSDL-T129", "BitTorrent tracker"),
    ("UCF-MSG-011", "PSDL-T130", "BitTorrent PEX"),
    ("UCF-MSG-012", "PSDL-T131", "Magnet URI"),
    ("UCF-NET-012", "PSDL-T132", "ICMP"),
    ("UCF-NET-023", "PSDL-T133", "HLS"),
    ("UCF-NET-024", "PSDL-T134", "MPEG-DASH"),
    ("UCF-OBS-005", "PSDL-T135", "NetFlow"),
    ("UCF-OBS-006", "PSDL-T136", "IPFIX"),
    ("UCF-OBS-007", "PSDL-T137", "sFlow"),
    ("UCF-P2P-004", "PSDL-T138", "Discv4"),
    ("UCF-P2P-005", "PSDL-T139", "Discv5"),
];

const EXPECTED_WAVE5A_R3_PSDS: [&str; 14] = [
    "PSDL-T085",
    "PSDL-T086",
    "PSDL-T087",
    "PSDL-T088",
    "PSDL-T089",
    "PSDL-T090",
    "PSDL-T091",
    "PSDL-T092",
    "PSDL-T093",
    "PSDL-T094",
    "PSDL-T095",
    "PSDL-T096",
    "PSDL-T097",
    "PSDL-T098",
];

const EXPECTED_WAVE5A_P2P_R2_PSDS: [&str; 12] = [
    "PSDL-T113",
    "PSDL-T114",
    "PSDL-T115",
    "PSDL-T116",
    "PSDL-T117",
    "PSDL-T118",
    "PSDL-T119",
    "PSDL-T120",
    "PSDL-T121",
    "PSDL-T122",
    "PSDL-T123",
    "PSDL-T124",
];

const EXPECTED_WAVE4_P8_PSDS: [&str; 9] = [
    "PSDL-T053",
    "PSDL-T054",
    "PSDL-T055",
    "PSDL-T056",
    "PSDL-T057",
    "PSDL-T058",
    "PSDL-T059",
    "PSDL-T060",
    "PSDL-T061",
];

const EXPECTED_WAVE4_P2P_PSDS: [&str; 9] = [
    "PSDL-T076",
    "PSDL-T077",
    "PSDL-T078",
    "PSDL-T079",
    "PSDL-T080",
    "PSDL-T081",
    "PSDL-T082",
    "PSDL-T083",
    "PSDL-T084",
];

const EXPECTED_WAVE3_R4_PSDS: [&str; 17] = [
    "PSDL-T027",
    "PSDL-T028",
    "PSDL-T029",
    "PSDL-T030",
    "PSDL-T031",
    "PSDL-T032",
    "PSDL-T033",
    "PSDL-T034",
    "PSDL-T035",
    "PSDL-T036",
    "PSDL-T037",
    "PSDL-T038",
    "PSDL-T039",
    "PSDL-T040",
    "PSDL-T041",
    "PSDL-T042",
    "PSDL-T043",
];

const EXPECTED_HANDSHAKE_V02_INVARIANTS: [&str; 9] = [
    "H-I21", "H-I22", "H-I23", "H-I24", "H-I25", "H-I26", "H-I27", "H-I28", "H-I29",
];

const EXPECTED_HARDWARE_EVIDENCE_INVARIANTS: [&str; 5] =
    ["HJS-I11", "HJS-I12", "HJS-I13", "HJS-I14", "HJS-I15"];

const REQUIRED_TAXONOMIC_TECHS: [&str; 16] = [
    "MPI",
    "RDMA",
    "RoCEv2",
    "iWARP",
    "NVLink",
    "CXL",
    "ISO 20022",
    "SWIFT",
    "Matter",
    "Thread",
    "CAN",
    "J1939",
    "SPIFFE",
    "SPIRE",
    "UCAN",
    "C2PA",
];

const REQUIRED_CONFIRMATION_CHAIN: [&str; 6] = [
    "DISCOVERED",
    "SENT",
    "ACKNOWLEDGED",
    "OBSERVED",
    "VERIFIED",
    "FINALIZED",
];

const REQUIRED_HOMOLOGATION_STAGES: [&str; 6] = ["H0", "H1", "H2", "H3", "H4", "H5"];

const REQUIRED_EVIDENCE_MATRIX: [(&str, &str, [bool; 6]); 13] = [
    (
        "EV-H-01",
        "Especificação e versão",
        [true, false, true, false, false, true],
    ),
    (
        "EV-H-02",
        "Identificador de implementação",
        [true, false, true, false, false, true],
    ),
    (
        "EV-H-03",
        "Log de handshake",
        [false, true, false, false, false, true],
    ),
    (
        "EV-H-04",
        "Certificado/fingerprint",
        [false, true, false, true, false, true],
    ),
    (
        "EV-H-05",
        "Identidade observada",
        [false, false, true, true, false, true],
    ),
    (
        "EV-H-06",
        "Fixture de mensagem",
        [false, false, true, false, false, true],
    ),
    (
        "EV-H-07",
        "Teste de autenticação",
        [false, false, false, true, false, true],
    ),
    (
        "EV-H-08",
        "Teste de autorização",
        [false, false, false, true, false, true],
    ),
    (
        "EV-H-09",
        "Registro de intenção",
        [false, false, false, false, true, true],
    ),
    (
        "EV-H-10",
        "Teste de idempotência",
        [false, false, true, false, true, true],
    ),
    (
        "EV-H-11",
        "Evidência de efeito externo",
        [false, false, false, false, true, true],
    ),
    (
        "EV-H-12",
        "Teste de recuperação",
        [false, false, false, false, true, true],
    ),
    (
        "EV-H-13",
        "Manifesto de evidências",
        [true, true, true, true, true, true],
    ),
];

const REQUIRED_UCF_REQS: [&str; 15] = [
    "UCF-REQ-001",
    "UCF-REQ-002",
    "UCF-REQ-003",
    "UCF-REQ-004",
    "UCF-REQ-005",
    "UCF-REQ-006",
    "UCF-REQ-007",
    "UCF-REQ-008",
    "UCF-REQ-009",
    "UCF-REQ-010",
    "UCF-REQ-011",
    "UCF-REQ-012",
    "UCF-REQ-013",
    "UCF-REQ-014",
    "UCF-REQ-015",
];

fn load_json(rel_path: &str) -> Value {
    let full_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let raw = fs::read_to_string(&full_path)
        .unwrap_or_else(|err| panic!("falha ao ler artefato em '{}': {err}", full_path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "artefato em '{}' não é JSON válido: {err}",
            full_path.display()
        )
    })
}

fn is_protocol_id(s: &str) -> bool {
    let Some((prefix, num)) = s.rsplit_once('-') else {
        return false;
    };
    let valid_family = EXPECTED_FAMILY_COUNTS
        .iter()
        .any(|(family, _)| *family == prefix);
    valid_family && num.len() == 3 && num.bytes().all(|b| b.is_ascii_digit())
}

fn is_tax_corr_id(s: &str) -> bool {
    let Some(num) = s.strip_prefix("TAX-CORR-") else {
        return false;
    };
    matches!(
        num,
        "01" | "02"
            | "03"
            | "04"
            | "05"
            | "06"
            | "07"
            | "08"
            | "09"
            | "10"
            | "11"
            | "12"
            | "13"
            | "14"
            | "15"
            | "16"
    )
}

fn is_iot_case_id(s: &str) -> bool {
    matches!(
        s,
        "IOT-TEL-001" | "IOT-TEL-002" | "IOT-TEL-003" | "IOT-TEL-004" | "IOT-TEL-005"
    )
}

fn is_external_integration_case_id(s: &str) -> bool {
    matches!(s, "EXT-INT-001" | "EXT-INT-002" | "EXT-INT-003")
}

fn is_evidence_id(s: &str) -> bool {
    let Some(num) = s.strip_prefix("EV-H-") else {
        return false;
    };
    matches!(
        num,
        "01" | "02" | "03" | "04" | "05" | "06" | "07" | "08" | "09" | "10" | "11" | "12" | "13"
    )
}

fn is_sha256_digest(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_psd_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("PSDL-") else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() == 4
        && bytes[0].is_ascii_uppercase()
        && bytes[1..].iter().all(|b| b.is_ascii_digit())
}

fn is_semver(s: &str) -> bool {
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if let Some(p) = pre {
        if p.is_empty()
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_homologation_track_state(state: &str) -> bool {
    matches!(
        state,
        "DISCOVERED"
            | "TRANSPORT_VERIFIED"
            | "PROTOCOL_VERIFIED"
            | "IDENTITY_VERIFIED"
            | "AUTHORITY_BOUND"
            | "EFFECT_RECONCILED"
            | "CONFORMANCE_VERIFIED"
    )
}

fn expected_stage_for_conformance_state(state: &str) -> Option<&'static str> {
    match state {
        "DISCOVERED" => Some("H0"),
        "TRANSPORT_VERIFIED" => Some("H1"),
        "PROTOCOL_VERIFIED" => Some("H2"),
        "IDENTITY_VERIFIED" | "AUTHORITY_BOUND" => Some("H3"),
        "EFFECT_RECONCILED" => Some("H4"),
        "CONFORMANCE_VERIFIED" => Some("H5"),
        _ => None,
    }
}

fn stage_index(stage: &str) -> Option<usize> {
    match stage {
        "H0" => Some(0),
        "H1" => Some(1),
        "H2" => Some(2),
        "H3" => Some(3),
        "H4" => Some(4),
        "H5" => Some(5),
        _ => None,
    }
}

fn has_r2_to_r4(rec: &Value) -> bool {
    rec["operation_classes"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .any(|c| matches!(c, "R2" | "R3" | "R4"))
        })
        .unwrap_or(false)
}

fn is_verified_psd_ref(psd_ref: &Value) -> bool {
    let Some(obj) = psd_ref.as_object() else {
        return false;
    };
    let Some(psd_id) = obj.get("psd_id").and_then(Value::as_str) else {
        return false;
    };
    let Some(psd_version) = obj.get("psd_version").and_then(Value::as_str) else {
        return false;
    };
    let Some(digest) = obj.get("declaration_digest").and_then(Value::as_str) else {
        return false;
    };
    is_psd_id(psd_id)
        && is_semver(psd_version)
        && is_sha256_digest(digest)
        && digest != "sha256:0000000000000000000000000000000000000000000000000000000000000000"
}

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r".*\S.*" => Ok(value.chars().any(|c| !c.is_whitespace())),
        r"^UCF-(NET|API|MSG|P2P|ID|STO|OT|HPC|OBS|FIN|TEL)-[0-9]{3}$" => Ok(is_protocol_id(value)),
        r"^TAX-CORR-(0[1-9]|1[0-6])$" => Ok(is_tax_corr_id(value)),
        r"^IOT-TEL-00[1-5]$" => Ok(is_iot_case_id(value)),
        r"^EXT-INT-00[1-3]$" => Ok(is_external_integration_case_id(value)),
        r"^EV-H-(0[1-9]|1[0-3])$" => Ok(is_evidence_id(value)),
        r"^sha256:[0-9a-f]{64}$" => Ok(is_sha256_digest(value)),
        r"^PSDL-[A-Z][0-9]{3}$" => Ok(is_psd_id(value)),
        r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$" => Ok(is_semver(value)),
        other => Err(format!(
            "padrão regex não suportado pelo validador fail-closed: '{other}'"
        )),
    }
}

fn resolve_local_ref<'a>(root_schema: &'a Value, ref_str: &str) -> Result<&'a Value, String> {
    let pointer = ref_str.strip_prefix('#').ok_or_else(|| {
        format!("referência $ref externa não permitida em validação local: '{ref_str}'")
    })?;
    root_schema
        .pointer(pointer)
        .ok_or_else(|| format!("referência local $ref não encontrada: '{ref_str}'"))
}

fn validate_against_schema(
    root_schema: &Value,
    schema: &Value,
    instance: &Value,
    path: &str,
) -> Result<(), String> {
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: nó de schema deve ser um objeto JSON"))?;

    if let Some(ref_str) = schema_obj.get("$ref").and_then(Value::as_str) {
        let target = resolve_local_ref(root_schema, ref_str)?;
        validate_against_schema(root_schema, target, instance, path)?;
    }

    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        for candidate in one_of {
            if validate_against_schema(root_schema, candidate, instance, path).is_ok() {
                matches += 1;
            }
        }
        if matches != 1 {
            return Err(format!(
                "{path}: valor deve casar exatamente 1 ramo de oneOf (casou {matches})"
            ));
        }
    }

    if let Some(all_of) = schema_obj.get("allOf").and_then(Value::as_array) {
        for (idx, subschema) in all_of.iter().enumerate() {
            validate_against_schema(
                root_schema,
                subschema,
                instance,
                &format!("{path}<allOf[{idx}]>"),
            )?;
        }
    }

    if let Some(if_schema) = schema_obj.get("if") {
        let condition_holds =
            validate_against_schema(root_schema, if_schema, instance, path).is_ok();
        if condition_holds {
            if let Some(then_schema) = schema_obj.get("then") {
                validate_against_schema(root_schema, then_schema, instance, path)?;
            }
        } else if let Some(else_schema) = schema_obj.get("else") {
            validate_against_schema(root_schema, else_schema, instance, path)?;
        }
    }

    if let Some(expected_const) = schema_obj.get("const") {
        if instance != expected_const {
            return Err(format!(
                "{path}: esperado const {expected_const}, obtido {instance}"
            ));
        }
    }

    if let Some(enum_vals) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_vals.iter().any(|candidate| candidate == instance) {
            return Err(format!("{path}: valor {instance} fora do enum permitido"));
        }
    }

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let ok = match expected_type {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "boolean" => instance.is_boolean(),
            "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
            "null" => instance.is_null(),
            other => {
                return Err(format!(
                    "{path}: tipo de schema não suportado em validação fail-closed: '{other}'"
                ))
            }
        };
        if !ok {
            return Err(format!(
                "{path}: tipo esperado '{expected_type}', obtido {instance}"
            ));
        }
    }

    if let Some(s) = instance.as_str() {
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if (s.chars().count() as u64) < min_len {
                return Err(format!("{path}: string menor que minLength={min_len}"));
            }
        }
        if let Some(pattern) = schema_obj.get("pattern").and_then(Value::as_str) {
            if !matches_supported_pattern(pattern, s)? {
                return Err(format!("{path}: string '{s}' não casa padrão '{pattern}'"));
            }
        }
    }

    if let Some(arr) = instance.as_array() {
        if let Some(min_items) = schema_obj.get("minItems").and_then(Value::as_u64) {
            if (arr.len() as u64) < min_items {
                return Err(format!(
                    "{path}: array com {} itens (< minItems={min_items})",
                    arr.len()
                ));
            }
        }
        if let Some(max_items) = schema_obj.get("maxItems").and_then(Value::as_u64) {
            if (arr.len() as u64) > max_items {
                return Err(format!(
                    "{path}: array com {} itens (> maxItems={max_items})",
                    arr.len()
                ));
            }
        }
        if schema_obj
            .get("uniqueItems")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let mut seen = BTreeSet::new();
            for item in arr {
                let encoded = serde_json::to_string(item).unwrap();
                if !seen.insert(encoded) {
                    return Err(format!("{path}: item duplicado viola uniqueItems=true"));
                }
            }
        }
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_against_schema(root_schema, item_schema, item, &format!("{path}[{idx}]"))?;
            }
        }
        if let Some(contains_schema) = schema_obj.get("contains") {
            let matched = arr.iter().enumerate().any(|(idx, item)| {
                validate_against_schema(
                    root_schema,
                    contains_schema,
                    item,
                    &format!("{path}[{idx}]"),
                )
                .is_ok()
            });
            if !matched {
                return Err(format!(
                    "{path}: nenhum item do array satisfaz a restrição contains"
                ));
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                let key = req
                    .as_str()
                    .ok_or_else(|| format!("{path}: required contém chave não string"))?;
                if !obj.contains_key(key) {
                    return Err(format!("{path}: campo obrigatório ausente '{key}'"));
                }
            }
        }
        let props = schema_obj.get("properties").and_then(Value::as_object);
        let disallow_extra = schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false);
        for (k, v) in obj {
            if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                validate_against_schema(root_schema, prop_schema, v, &format!("{path}.{k}"))?;
            } else if disallow_extra {
                return Err(format!(
                    "{path}: campo desconhecido '{k}' rejeitado por additionalProperties=false"
                ));
            }
        }
    }

    Ok(())
}

fn validate_catalog_semantics(schema: &Value, catalog: &Value) -> Result<(), String> {
    validate_against_schema(schema, schema, catalog, "$")?;

    // 1. Cabeçalho epistêmico e travas obrigatórias
    let header = &catalog["epistemic_header"];
    if header["implementation_lock"] != "IMPLEMENTATION_NOT_AUTHORIZED" {
        return Err("trava IMPLEMENTATION_NOT_AUTHORIZED ausente ou violada".to_string());
    }
    if header["freeze_lock"] != "FREEZE_NOT_AUTHORIZED" {
        return Err("trava FREEZE_NOT_AUTHORIZED ausente ou violada".to_string());
    }
    if header["universal_connectivity_implies_authority"] != Value::Bool(false)
        || header["protocol_identity_implies_arkhe_authority"] != Value::Bool(false)
    {
        return Err(
            "cabeçalho epistêmico viola separação ProtocolIdentity != ArkheAuthority".to_string(),
        );
    }

    // 2. Exatamente 138 IDs únicos com contagem exata por família e 16 campos obrigatórios
    let protocols = catalog["protocols"]
        .as_array()
        .ok_or_else(|| "protocols deve ser um array".to_string())?;
    if protocols.len() != 138 {
        return Err(format!(
            "catálogo deve conter exatamente 138 registros, obtido {}",
            protocols.len()
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut seen_psd_ids = BTreeSet::new();
    let mut seen_psd_digests = BTreeSet::new();
    let mut family_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut id_to_record: BTreeMap<String, &Value> = BTreeMap::new();

    for (idx, rec) in protocols.iter().enumerate() {
        let obj = rec
            .as_object()
            .ok_or_else(|| format!("protocols[{idx}] deve ser objeto"))?;
        for field in REQUIRED_PROTOCOL_FIELDS {
            if !obj.contains_key(field) {
                return Err(format!("protocols[{idx}] sem campo obrigatório '{field}'"));
            }
        }
        for key in obj.keys() {
            if !REQUIRED_PROTOCOL_FIELDS.contains(&key.as_str())
                && !ALLOWED_OPTIONAL_PROTOCOL_FIELDS.contains(&key.as_str())
            {
                return Err(format!(
                    "protocols[{idx}] contém campo não permitido '{key}'"
                ));
            }
        }

        let pid = rec["protocol_id"]
            .as_str()
            .ok_or_else(|| format!("protocols[{idx}].protocol_id ausente"))?;
        if !seen_ids.insert(pid.to_string()) {
            return Err(format!("protocol_id duplicado no catálogo: '{pid}'"));
        }

        let domain = rec["domain"]
            .as_str()
            .ok_or_else(|| format!("protocols[{idx}].domain ausente"))?;
        let prefix = pid
            .rsplit_once('-')
            .map(|(p, _)| p)
            .ok_or_else(|| format!("protocol_id malformado: '{pid}'"))?;
        if prefix != domain {
            return Err(format!(
                "prefixo '{prefix}' de '{pid}' diverge de domain '{domain}'"
            ));
        }
        *family_counts.entry(domain.to_string()).or_insert(0) += 1;
        id_to_record.insert(pid.to_string(), rec);

        // Regra H-SA-I02 e exigência de evidência auditável na trilha H0–H5
        let conf_state = rec["conformance_state"]
            .as_str()
            .ok_or_else(|| format!("protocols[{idx}].conformance_state ausente"))?;
        let psd_ref = &rec["psd_ref"];

        if is_verified_psd_ref(psd_ref) {
            let psd_id = psd_ref["psd_id"].as_str().unwrap();
            let digest = psd_ref["declaration_digest"].as_str().unwrap();
            if !seen_psd_ids.insert(psd_id.to_string()) {
                return Err(format!("psd_id duplicado no catálogo: '{psd_id}'"));
            }
            if !seen_psd_digests.insert(digest.to_string()) {
                return Err(format!(
                    "declaration_digest duplicado no catálogo: '{digest}'"
                ));
            }
        } else if psd_ref.get("status").and_then(Value::as_str) != Some("PENDING_PSD") {
            return Err(format!(
                "registro '{pid}' possui psd_ref inválido ou digest zerado"
            ));
        }

        if is_homologation_track_state(conf_state) {
            if has_r2_to_r4(rec) && !is_verified_psd_ref(psd_ref) {
                return Err(format!(
                    "violação H-SA-I02 em '{pid}': protocolo com classe R2–R4 em '{conf_state}' exige psd_ref verificado completo"
                ));
            }
            let Some(ev) = rec.get("homologation_evidence") else {
                return Err(format!(
                    "registro '{pid}' em '{conf_state}' sem homologation_evidence auditável"
                ));
            };
            let expected_stage = expected_stage_for_conformance_state(conf_state).unwrap();
            if ev["achieved_stage"].as_str() != Some(expected_stage) {
                return Err(format!(
                    "registro '{pid}' em '{conf_state}' declara achieved_stage '{}' em vez de '{expected_stage}'",
                    ev["achieved_stage"]
                ));
            }
            let ev_digest = ev["artifact_digest"].as_str().unwrap_or("");
            if !is_sha256_digest(ev_digest)
                || ev_digest
                    == "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            {
                return Err(format!(
                    "registro '{pid}' possui artifact_digest inválido em homologation_evidence"
                ));
            }
            let s_idx = stage_index(expected_stage).unwrap();
            let declared_ev_ids: BTreeSet<&str> = ev["evidence_ids"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            for (req_ev_id, _, flags) in REQUIRED_EVIDENCE_MATRIX {
                if flags[s_idx] && !declared_ev_ids.contains(req_ev_id) {
                    return Err(format!(
                        "registro '{pid}' em '{expected_stage}' omite evidência obrigatória '{req_ev_id}'"
                    ));
                }
            }
        } else if conf_state == "NOT_ASSESSED" && rec.get("homologation_evidence").is_some() {
            return Err(format!(
                "registro '{pid}' em NOT_ASSESSED não deve declarar homologation_evidence"
            ));
        }

        // Nenhum registro concede autoridade implícita ou promove ACK para VERIFIED
        if rec["authority_binding"]["grants_arkhe_authority"] != Value::Bool(false)
            || rec["authority_binding"]["promotes_protocol_identity_to_arkhe_authority"]
                != Value::Bool(false)
        {
            return Err(format!(
                "registro '{pid}' viola separação ProtocolIdentity != ArkheAuthority"
            ));
        }
        if rec["finality_model"]["ack_is_verified"] != Value::Bool(false)
            || rec["finality_model"]["timeout_state"] != "UNCONFIRMED"
        {
            return Err(format!(
                "registro '{pid}' viola ACKNOWLEDGED != VERIFIED ou estado UNCONFIRMED"
            ));
        }
    }

    for (family, expected_count) in EXPECTED_FAMILY_COUNTS {
        let actual = family_counts.get(family).copied().unwrap_or(0);
        if actual != expected_count {
            return Err(format!(
                "contagem da família '{family}' divergente: esperado {expected_count}, obtido {actual}"
            ));
        }
        // Verifica numeração sequencial contígua 001..=N
        for n in 1..=expected_count {
            let expected_id = format!("{family}-{n:03}");
            if !seen_ids.contains(&expected_id) {
                return Err(format!(
                    "ID canônico obrigatório ausente na sequência: '{expected_id}'"
                ));
            }
        }
    }

    // 3. 16 regras de não-colapso taxonômico (Seção 6)
    let corrections = catalog["taxonomic_corrections"]
        .as_array()
        .ok_or_else(|| "taxonomic_corrections deve ser array".to_string())?;
    if corrections.len() != 16 {
        return Err(format!(
            "esperadas 16 correções taxonômicas, obtidas {}",
            corrections.len()
        ));
    }
    let mut seen_techs = BTreeSet::new();
    let mut seen_corr_ids = BTreeSet::new();
    for corr in corrections {
        let cid = corr["correction_id"].as_str().unwrap_or("");
        if !seen_corr_ids.insert(cid.to_string()) {
            return Err(format!("correction_id duplicado: '{cid}'"));
        }
        let tech = corr["technology"].as_str().unwrap_or("");
        if !seen_techs.insert(tech.to_string()) {
            return Err(format!(
                "tecnologia duplicada em taxonomic_corrections: '{tech}'"
            ));
        }
        if tech == "C2PA" {
            if !corr["catalog_protocol_id"].is_null() {
                return Err("C2PA não deve colapsar com um protocol_id de transporte".to_string());
            }
            if corr["external_contract_ref"].as_str() != Some("AOS-PROVENANCE-001") {
                return Err("C2PA deve referenciar AOS-PROVENANCE-001".to_string());
            }
            let Some(c2pa_psd) = corr.get("psd_ref") else {
                return Err("TAX-CORR-16 (C2PA) deve vincular psd_ref (PSDL-T012)".to_string());
            };
            if !is_verified_psd_ref(c2pa_psd) || c2pa_psd["psd_id"].as_str() != Some("PSDL-T012") {
                return Err(
                    "TAX-CORR-16 (C2PA) deve referenciar psd_ref verificado PSDL-T012".to_string(),
                );
            }
            let c2pa_psd_id = c2pa_psd["psd_id"].as_str().unwrap();
            let c2pa_digest = c2pa_psd["declaration_digest"].as_str().unwrap();
            if !seen_psd_ids.insert(c2pa_psd_id.to_string()) {
                return Err(format!("psd_id duplicado em TAX-CORR-16: '{c2pa_psd_id}'"));
            }
            if !seen_psd_digests.insert(c2pa_digest.to_string()) {
                return Err(format!(
                    "declaration_digest duplicado em TAX-CORR-16: '{c2pa_digest}'"
                ));
            }
        } else {
            let ref_pid = corr["catalog_protocol_id"].as_str().ok_or_else(|| {
                format!("correção taxonômica para '{tech}' deve apontar para catalog_protocol_id válido")
            })?;
            let rec = id_to_record.get(ref_pid).ok_or_else(|| {
                format!(
                    "correção taxonômica '{tech}' referencia protocol_id inexistente '{ref_pid}'"
                )
            })?;
            if rec["name"].as_str() != Some(tech) {
                return Err(format!(
                    "correção taxonômica '{tech}' aponta para '{ref_pid}' cujo name é '{}'",
                    rec["name"]
                ));
            }
        }
    }
    for req_tech in REQUIRED_TAXONOMIC_TECHS {
        if !seen_techs.contains(req_tech) {
            return Err(format!(
                "regra de não-colapso taxonômico ausente para '{req_tech}'"
            ));
        }
    }
    // Verifica não-colapso direto entre pares críticos nos registros
    let non_collapse_pairs = [
        ("UCF-HPC-002", "UCF-HPC-003"), // RDMA != RoCEv2
        ("UCF-HPC-003", "UCF-HPC-004"), // RoCEv2 != iWARP
        ("UCF-HPC-006", "UCF-HPC-007"), // NVLink != CXL
        ("UCF-FIN-002", "UCF-FIN-003"), // ISO 20022 != SWIFT
        ("UCF-OT-006", "UCF-OT-007"),   // Matter != Thread
        ("UCF-OT-004", "UCF-OT-005"),   // CAN != J1939
        ("UCF-ID-003", "UCF-ID-004"),   // SPIFFE != SPIRE
        ("UCF-ID-003", "UCF-ID-005"),   // SPIFFE != UCAN
    ];
    for (a, b) in non_collapse_pairs {
        let ra = id_to_record
            .get(a)
            .ok_or_else(|| format!("ausente '{a}'"))?;
        let rb = id_to_record
            .get(b)
            .ok_or_else(|| format!("ausente '{b}'"))?;
        if ra["technical_role"] == rb["technical_role"] && ra["layer"] == rb["layer"] {
            return Err(format!(
                "colapso taxonômico detectado entre '{a}' ({}) e '{b}' ({})",
                ra["name"], rb["name"]
            ));
        }
    }

    // 4. 5 casos IoT/Telemetria sem colapso de IDENTITY_BINDING_RECORD / AOS-CAUSALITY-001
    let iot_cases = catalog["iot_telemetry_cases"]
        .as_array()
        .ok_or_else(|| "iot_telemetry_cases deve ser array".to_string())?;
    if iot_cases.len() != 5 {
        return Err(format!(
            "esperados 5 casos IoT/Telemetria, obtidos {}",
            iot_cases.len()
        ));
    }
    let mut seen_iot_ids = BTreeSet::new();
    for case in iot_cases {
        let cid = case["case_id"].as_str().unwrap_or("");
        if !seen_iot_ids.insert(cid.to_string()) {
            return Err(format!("case_id IoT duplicado: '{cid}'"));
        }
        for pid_val in case["protocol_ids"].as_array().unwrap() {
            let pid = pid_val.as_str().unwrap_or("");
            if !id_to_record.contains_key(pid) {
                return Err(format!(
                    "caso IoT '{cid}' referencia protocol_id inexistente '{pid}'"
                ));
            }
        }
        if case["identity_binding_contract"] != "AOS-IDENTITY-BINDING-001"
            || case["identity_binding_record_type"] != "IDENTITY_BINDING_RECORD"
            || case["collapses_identity_binding"] != Value::Bool(false)
            || case["causality_contract"] != "AOS-CAUSALITY-001"
            || case["collapses_causality"] != Value::Bool(false)
            || case["telemetry_is_auxiliary_only"] != Value::Bool(true)
            || case["ack_implies_verified"] != Value::Bool(false)
            || case["grants_arkhe_authority"] != Value::Bool(false)
        {
            return Err(format!(
                "caso IoT '{cid}' colapsa IDENTITY_BINDING_RECORD, AOS-CAUSALITY-001 ou autoridade"
            ));
        }
    }

    // 4b. 3 casos obrigatórios de integração externa sob AOS-INTENT-001 (EXT-INT-001..003)
    let ext_cases = catalog["external_integration_cases"]
        .as_array()
        .ok_or_else(|| "external_integration_cases deve ser array".to_string())?;
    if ext_cases.len() != 3 {
        return Err(format!(
            "esperados 3 casos de integração externa, obtidos {}",
            ext_cases.len()
        ));
    }
    let mut seen_ext_ids = BTreeSet::new();
    let mut seen_ext_domains = BTreeSet::new();
    for case in ext_cases {
        let cid = case["case_id"].as_str().unwrap_or("");
        if !is_external_integration_case_id(cid) {
            return Err(format!(
                "case_id de integração externa inválido: '{cid}' (esperado EXT-INT-001..003)"
            ));
        }
        if !seen_ext_ids.insert(cid.to_string()) {
            return Err(format!("case_id de integração externa duplicado: '{cid}'"));
        }
        let domain = case["domain"].as_str().unwrap_or("");
        if !seen_ext_domains.insert(domain.to_string()) {
            return Err(format!(
                "domain de integração externa duplicado: '{domain}'"
            ));
        }
        let pids = case["protocol_ids"]
            .as_array()
            .ok_or_else(|| format!("caso externo '{cid}' exige array protocol_ids"))?;
        if pids.is_empty() {
            return Err(format!(
                "caso externo '{cid}' deve referenciar ao menos um protocol_id"
            ));
        }
        for pid_val in pids {
            let pid = pid_val.as_str().unwrap_or("");
            if !id_to_record.contains_key(pid) {
                return Err(format!(
                    "caso externo '{cid}' referencia protocol_id inexistente '{pid}'"
                ));
            }
        }
        if case["intent_contract"] != "AOS-INTENT-001"
            || case["requires_k_idem_and_outbox"] != Value::Bool(true)
            || case["ack_implies_finalized_or_published"] != Value::Bool(false)
            || case["retry_policy"] != "NO_BLIND_RETRY"
            || case["enforces_rate_limits"] != Value::Bool(true)
            || case["identity_binding_contract"] != "AOS-IDENTITY-BINDING-001"
            || case["identity_binding_record_type"] != "IDENTITY_BINDING_RECORD"
            || case["collapses_identity_binding"] != Value::Bool(false)
            || case["causality_contract"] != "AOS-CAUSALITY-001"
            || case["collapses_causality"] != Value::Bool(false)
            || case["grants_arkhe_authority"] != Value::Bool(false)
        {
            return Err(format!(
                "caso de integração externa '{cid}' viola travas normativas de AOS-INTENT-001, identidade, causalidade ou autoridade"
            ));
        }
        let rule = case["fail_closed_rule"].as_str().unwrap_or("");
        if rule.trim().is_empty() {
            return Err(format!(
                "caso de integração externa '{cid}' exige fail_closed_rule não vazio"
            ));
        }
    }
    for req_id in ["EXT-INT-001", "EXT-INT-002", "EXT-INT-003"] {
        if !seen_ext_ids.contains(req_id) {
            return Err(format!(
                "caso obrigatório de integração externa ausente: '{req_id}'"
            ));
        }
    }
    for req_domain in [
        "PAYMENT_GATEWAY",
        "FISCAL_PROVIDER_BR",
        "SOCIAL_POSTING_API",
    ] {
        if !seen_ext_domains.contains(req_domain) {
            return Err(format!(
                "domínio obrigatório de integração externa ausente: '{req_domain}'"
            ));
        }
    }

    // 5. Modelo H0–H5, matriz de 13 evidências e cadeia de confirmação
    let hom = &catalog["homologation_model"];
    let stages: Vec<&str> = hom["stages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["stage"].as_str())
        .collect();
    if stages.as_slice() != REQUIRED_HOMOLOGATION_STAGES {
        return Err(format!("etapas H0–H5 inválidas: {stages:?}"));
    }

    let matrix = hom["evidence_matrix"].as_array().unwrap();
    if matrix.len() != REQUIRED_EVIDENCE_MATRIX.len() {
        return Err(format!(
            "matriz H0–H5 deve ter 13 evidências, obtidas {}",
            matrix.len()
        ));
    }
    for (idx, (exp_id, exp_name, exp_flags)) in REQUIRED_EVIDENCE_MATRIX.iter().enumerate() {
        let row = &matrix[idx];
        if row["evidence_id"].as_str() != Some(*exp_id)
            || row["evidence_name"].as_str() != Some(*exp_name)
        {
            return Err(format!(
                "linha {idx} da matriz H0–H5 divergente: esperado ({exp_id}, {exp_name}), obtido ({}, {})",
                row["evidence_id"], row["evidence_name"]
            ));
        }
        let actual_flags = [
            row["H0"].as_bool().unwrap_or(false),
            row["H1"].as_bool().unwrap_or(false),
            row["H2"].as_bool().unwrap_or(false),
            row["H3"].as_bool().unwrap_or(false),
            row["H4"].as_bool().unwrap_or(false),
            row["H5"].as_bool().unwrap_or(false),
        ];
        if actual_flags != *exp_flags {
            return Err(format!(
                "flags H0–H5 de '{exp_id}' divergentes: esperado {exp_flags:?}, obtido {actual_flags:?}"
            ));
        }
    }

    let chain = &hom["confirmation_chain"];
    let ordered: Vec<&str> = chain["ordered_states"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if ordered.as_slice() != REQUIRED_CONFIRMATION_CHAIN {
        return Err(format!("cadeia de confirmação inválida: {ordered:?}"));
    }
    if chain["ack_auto_promotes_to_verified"] != Value::Bool(false)
        || chain["timeout_after_dispatch_state"] != "UNCONFIRMED"
        || chain["reconnect_or_retry_proves_failure"] != Value::Bool(false)
    {
        return Err(
            "cadeia de confirmação viola ACKNOWLEDGED != VERIFIED ou UNCONFIRMED".to_string(),
        );
    }

    // 6. Todos os 15 requisitos UCF-REQ-001..015
    let reqs = catalog["universal_adapter_requirements"]
        .as_array()
        .unwrap();
    let req_ids: Vec<&str> = reqs
        .iter()
        .filter_map(|r| r["requirement_id"].as_str())
        .collect();
    if req_ids.as_slice() != REQUIRED_UCF_REQS {
        return Err(format!(
            "requisitos UCF-REQ-001..015 inválidos: {req_ids:?}"
        ));
    }

    // 7. Matriz de costura cross_layer_bindings (Handshake v0.2 + Hardware Evidence Schema)
    if let Some(bindings) = catalog.get("cross_layer_bindings") {
        if let Some(hs) = bindings.get("handshake_v0_2") {
            if hs["psd_gate_invariant"].as_str() != Some("H-SA-I02") {
                return Err(
                    "cross_layer_bindings.handshake_v0_2 deve declarar psd_gate_invariant=H-SA-I02"
                        .to_string(),
                );
            }
            let hs_invs: BTreeSet<&str> = hs["invariants"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            for req_inv in EXPECTED_HANDSHAKE_V02_INVARIANTS {
                if !hs_invs.contains(req_inv) {
                    return Err(format!(
                        "cross_layer_bindings.handshake_v0_2 omite invariante '{req_inv}'"
                    ));
                }
            }
        }
        if let Some(hw) = bindings.get("hardware_evidence_schema") {
            if hw["envelope_type"].as_str() != Some("NETWORK_EVIDENCE_ENVELOPE") {
                return Err(
                    "cross_layer_bindings.hardware_evidence_schema deve declarar envelope_type=NETWORK_EVIDENCE_ENVELOPE"
                        .to_string(),
                );
            }
            let hw_invs: BTreeSet<&str> = hw["invariants"]
                .as_array()
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            for req_inv in EXPECTED_HARDWARE_EVIDENCE_INVARIANTS {
                if !hw_invs.contains(req_inv) {
                    return Err(format!(
                        "cross_layer_bindings.hardware_evidence_schema omite invariante '{req_inv}'"
                    ));
                }
            }
        }
    }

    Ok(())
}

fn validate_catalog_psdl_fixture_cross_refs(
    catalog: &Value,
    fixtures: &Value,
) -> Result<(), String> {
    let positive_psds = fixtures
        .get("positive_psds")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "FAIL_CLOSED: positive_psds ausente em ARKHE-OS-PSDL-FIXTURES-v0.1.json".to_string()
        })?;
    if positive_psds.len() != 139 {
        return Err(format!(
            "FAIL_CLOSED: esperadas 139 PSDs positivas em ARKHE-OS-PSDL-FIXTURES-v0.1.json, obtidas {}",
            positive_psds.len()
        ));
    }

    let mut fixture_map: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    for psd in positive_psds {
        let psd_id = psd["psd_id"]
            .as_str()
            .ok_or_else(|| "FAIL_CLOSED: fixture PSDL sem psd_id".to_string())?;
        let protocol_id = psd["protocol_id"]
            .as_str()
            .ok_or_else(|| format!("FAIL_CLOSED: fixture '{psd_id}' sem protocol_id"))?;
        let digest = psd["declaration_digest"]
            .as_str()
            .ok_or_else(|| format!("FAIL_CLOSED: fixture '{psd_id}' sem declaration_digest"))?;
        if fixture_map.insert(psd_id, (protocol_id, digest)).is_some() {
            return Err(format!(
                "FAIL_CLOSED: psd_id duplicado em ARKHE-OS-PSDL-FIXTURES-v0.1.json: '{psd_id}'"
            ));
        }
    }

    let mut matched_psd_ids: BTreeSet<&str> = BTreeSet::new();

    let protocols = catalog["protocols"]
        .as_array()
        .ok_or_else(|| "FAIL_CLOSED: protocols ausente no catálogo UCF".to_string())?;
    for rec in protocols {
        let pid = rec["protocol_id"].as_str().unwrap_or("<desconhecido>");
        let psd_ref = &rec["psd_ref"];
        if psd_ref.get("status").and_then(Value::as_str) == Some("PENDING_PSD") {
            continue;
        }
        let psd_id = psd_ref
            .get("psd_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!("FAIL_CLOSED: psd_ref concreto sem psd_id no protocolo '{pid}'")
            })?;
        let catalog_digest = psd_ref
            .get("declaration_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!("FAIL_CLOSED: psd_ref concreto sem declaration_digest no protocolo '{pid}'")
            })?;
        let Some(&(fixture_pid, fixture_digest)) = fixture_map.get(psd_id) else {
            return Err(format!(
                "FAIL_CLOSED: psd_ref '{psd_id}' do protocolo '{pid}' não existe em ARKHE-OS-PSDL-FIXTURES-v0.1.json"
            ));
        };
        if fixture_pid != pid {
            return Err(format!(
                "FAIL_CLOSED: divergência de protocol_id para '{psd_id}': catálogo='{pid}', fixture='{fixture_pid}'"
            ));
        }
        if catalog_digest != fixture_digest {
            return Err(format!(
                "FAIL_CLOSED: divergência de declaration_digest em '{psd_id}' ('{pid}'): catálogo='{catalog_digest}', fixture='{fixture_digest}'"
            ));
        }
        if !matched_psd_ids.insert(psd_id) {
            return Err(format!(
                "FAIL_CLOSED: psd_id '{psd_id}' referenciado mais de uma vez no catálogo UCF"
            ));
        }
    }

    let corrections = catalog["taxonomic_corrections"]
        .as_array()
        .ok_or_else(|| "FAIL_CLOSED: taxonomic_corrections ausente no catálogo UCF".to_string())?;
    for corr in corrections {
        let Some(psd_ref) = corr.get("psd_ref") else {
            continue;
        };
        let cid = corr["correction_id"].as_str().unwrap_or("<desconhecido>");
        let psd_id = psd_ref
            .get("psd_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!("FAIL_CLOSED: psd_ref sem psd_id em taxonomic_corrections '{cid}'")
            })?;
        let catalog_digest = psd_ref
            .get("declaration_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                format!(
                    "FAIL_CLOSED: psd_ref sem declaration_digest em taxonomic_corrections '{cid}'"
                )
            })?;
        let Some(&(fixture_pid, fixture_digest)) = fixture_map.get(psd_id) else {
            return Err(format!(
                "FAIL_CLOSED: psd_ref '{psd_id}' em '{cid}' não existe em ARKHE-OS-PSDL-FIXTURES-v0.1.json"
            ));
        };
        if cid == "TAX-CORR-16" && fixture_pid != "UCF-PROV-C2PA" {
            return Err(format!(
                "FAIL_CLOSED: TAX-CORR-16 (C2PA) esperava protocol_id 'UCF-PROV-C2PA' na fixture '{psd_id}', obtido '{fixture_pid}'"
            ));
        }
        if catalog_digest != fixture_digest {
            return Err(format!(
                "FAIL_CLOSED: divergência de declaration_digest em '{psd_id}' ('{cid}'): catálogo='{catalog_digest}', fixture='{fixture_digest}'"
            ));
        }
        if !matched_psd_ids.insert(psd_id) {
            return Err(format!(
                "FAIL_CLOSED: psd_id '{psd_id}' referenciado mais de uma vez no catálogo UCF"
            ));
        }
    }

    if matched_psd_ids.len() != fixture_map.len() {
        return Err(format!(
            "FAIL_CLOSED: cobertura cruzada incompleta entre Catálogo UCF e Fixtures PSDL: {}/{} correspondências",
            matched_psd_ids.len(),
            fixture_map.len()
        ));
    }

    Ok(())
}

fn flip_last_hex_char(digest: &str) -> String {
    let mut chars: Vec<char> = digest.chars().collect();
    let last = chars.last_mut().expect("digest sha256 não pode ser vazio");
    *last = if *last == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

#[test]
fn validates_canonical_ucf_protocol_catalog_and_core_contract_refs() {
    let schema = load_json(SCHEMA_REL_PATH);
    let catalog = load_json(CATALOG_REL_PATH);

    // Verifica metadados Draft 2020-12 do schema
    assert_eq!(
        schema["$schema"].as_str(),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "schema deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema["additionalProperties"].as_bool(),
        Some(false),
        "schema raiz deve operar em modo fechado (additionalProperties: false)"
    );

    // Verifica paridade exata de $id com os contratos centrais sem redefini-los
    let auth_schema = load_json(CORE_AUTH_SCHEMA_REL_PATH);
    let effect_schema = load_json(CORE_EFFECT_SCHEMA_REL_PATH);
    let recovery_schema = load_json(CORE_RECOVERY_SCHEMA_REL_PATH);
    let id_binding_schema = load_json(IDENTITY_BINDING_SCHEMA_REL_PATH);
    let causality_schema = load_json(CAUSALITY_SCHEMA_REL_PATH);
    let provenance_schema = load_json(PROVENANCE_SCHEMA_REL_PATH);
    let risk_schema = load_json(RISK_SCHEMA_REL_PATH);

    let refs = &catalog["immutable_contract_refs"];
    assert_eq!(refs["AOS-AUTH-001"], auth_schema["$id"]);
    assert_eq!(refs["AOS-EFFECT-001"], effect_schema["$id"]);
    assert_eq!(refs["AOS-RECOVERY-001"], recovery_schema["$id"]);
    assert_eq!(refs["AOS-IDENTITY-BINDING-001"], id_binding_schema["$id"]);
    assert_eq!(refs["AOS-CAUSALITY-001"], causality_schema["$id"]);
    assert_eq!(refs["AOS-PROVENANCE-001"], provenance_schema["$id"]);
    assert_eq!(refs["AOS-UCF-RISK-CLASSIFICATION-v0.1"], risk_schema["$id"]);

    validate_catalog_semantics(&schema, &catalog)
        .unwrap_or_else(|err| panic!("catálogo canônico UCF falhou validação fail-closed: {err}"));

    // Guarda cruzada fail-closed: 139/139 psd_ref concretos (138 protocols[*] + TAX-CORR-16)
    // devem existir em ARKHE-OS-PSDL-FIXTURES-v0.1.json com declaration_digest idêntico.
    let psdl_fixtures = load_json(PSDL_FIXTURES_REL_PATH);
    validate_catalog_psdl_fixture_cross_refs(&catalog, &psdl_fixtures).unwrap_or_else(|err| {
        panic!("guarda cruzada Catálogo UCF <-> Fixtures PSDL falhou: {err}")
    });

    // Verifica Ondas 1..5 de homologação H0: 138/138 (100%) em H0 (DISCOVERED)
    // com PSDL-T001..T011 e PSDL-T013..T139, 0/138 em NOT_ASSESSED,
    // e 100% de correspondência de digest com as 139 PSDs positivas (138 catálogo + C2PA em TAX-CORR-16)
    let positive_psds = psdl_fixtures["positive_psds"]
        .as_array()
        .expect("ARKHE-OS-PSDL-FIXTURES-v0.1.json deve declarar positive_psds");
    assert_eq!(
        positive_psds.len(),
        139,
        "fixtures PSDL devem conter exatamente 139 PSDs positivas (PSDL-T001..T139)"
    );
    let psds_by_id: BTreeMap<&str, &Value> = positive_psds
        .iter()
        .map(|p| (p["psd_id"].as_str().unwrap(), p))
        .collect();
    let protocols = catalog["protocols"].as_array().unwrap();
    let mut h0_records: BTreeMap<&str, &Value> = BTreeMap::new();
    let mut h0_families: BTreeSet<&str> = BTreeSet::new();
    let mut pending_count = 0usize;
    let mut r4_total = 0usize;
    let mut r4_not_assessed: Vec<&str> = Vec::new();
    let mut r2_r4_not_assessed: Vec<&str> = Vec::new();
    let mut p8_not_assessed: Vec<&str> = Vec::new();
    let mut fin_not_assessed: Vec<&str> = Vec::new();
    for rec in protocols {
        let pid = rec["protocol_id"].as_str().unwrap();
        let is_r4 = rec["operation_classes"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|c| c.as_str() == Some("R4")));
        let is_r2_to_r4 = has_r2_to_r4(rec);
        let is_p8_or_id =
            rec["layer"].as_str() == Some("P8") || rec["domain"].as_str() == Some("UCF-ID");
        let is_fin = rec["domain"].as_str() == Some("UCF-FIN");
        if is_r4 {
            r4_total += 1;
        }
        match rec["conformance_state"].as_str().unwrap() {
            "DISCOVERED" => {
                h0_records.insert(pid, rec);
                h0_families.insert(rec["domain"].as_str().unwrap());
            }
            "NOT_ASSESSED" => {
                assert_eq!(rec["psd_ref"]["status"].as_str(), Some("PENDING_PSD"));
                if is_r4 {
                    r4_not_assessed.push(pid);
                }
                if is_r2_to_r4 {
                    r2_r4_not_assessed.push(pid);
                }
                if is_p8_or_id {
                    p8_not_assessed.push(pid);
                }
                if is_fin {
                    fin_not_assessed.push(pid);
                }
                pending_count += 1;
            }
            other => panic!("estado inesperado no catálogo canônico para '{pid}': '{other}'"),
        }
    }
    assert_eq!(
        h0_records.len(),
        138,
        "Ondas 1..5 H0 devem conter exatamente 138/138 (100%) protocolos homologados em H0"
    );
    assert_eq!(
        pending_count, 0,
        "Onda 5 H0 exige 0 protocolos em NOT_ASSESSED"
    );
    assert_eq!(
        r4_total, 27,
        "catálogo UCF deve conter exatamente 27 protocolos com classe R4"
    );
    assert!(
        r4_not_assessed.is_empty(),
        "Onda 3 H0 exige 0 protocolos R4 em NOT_ASSESSED, mas restam: {r4_not_assessed:?}"
    );
    assert!(
        r2_r4_not_assessed.is_empty(),
        "Onda 5A H0 exige 0 protocolos R2–R4 em NOT_ASSESSED (100% H-SA-I02), mas restam: {r2_r4_not_assessed:?}"
    );
    assert!(
        p8_not_assessed.is_empty(),
        "Onda 4 H0 exige 0 protocolos P8/UCF-ID em NOT_ASSESSED, mas restam: {p8_not_assessed:?}"
    );
    assert!(
        fin_not_assessed.is_empty(),
        "Onda 4 H0 exige 0 protocolos UCF-FIN em NOT_ASSESSED, mas restam: {fin_not_assessed:?}"
    );

    for (expected_pid, expected_psd_id, expected_name) in EXPECTED_H0_PROTOCOLS {
        let rec = h0_records
            .get(expected_pid)
            .unwrap_or_else(|| panic!("protocolo da onda H0 ausente: '{expected_pid}'"));
        assert_eq!(rec["name"].as_str(), Some(expected_name));
        assert_eq!(rec["documentary_state"].as_str(), Some("PROFILE_SPECIFIED"));
        assert_eq!(rec["psd_ref"]["psd_id"].as_str(), Some(expected_psd_id));
        assert_eq!(
            rec["homologation_evidence"]["achieved_stage"].as_str(),
            Some("H0")
        );

        let fixture_psd = psds_by_id
            .get(expected_psd_id)
            .unwrap_or_else(|| panic!("fixture PSDL ausente para '{expected_psd_id}'"));
        assert_eq!(
            fixture_psd["protocol_id"].as_str(),
            Some(expected_pid),
            "protocol_id divergente entre catálogo e fixture '{expected_psd_id}'"
        );
        let expected_digest = fixture_psd["declaration_digest"].as_str().unwrap();
        assert_eq!(
            rec["psd_ref"]["declaration_digest"].as_str(),
            Some(expected_digest),
            "declaration_digest divergente entre catálogo e fixture '{expected_psd_id}' ({expected_pid})"
        );
        assert_eq!(
            rec["homologation_evidence"]["artifact_digest"].as_str(),
            Some(expected_digest),
            "artifact_digest divergente entre catálogo e fixture '{expected_psd_id}' ({expected_pid})"
        );
    }

    // Verifica fechamento 16/16 das correções taxonômicas da Seção 6 com PSD verificada
    let mut verified_tax_corrs = 0usize;
    for corr in catalog["taxonomic_corrections"].as_array().unwrap() {
        let cid = corr["correction_id"].as_str().unwrap();
        if cid == "TAX-CORR-16" {
            let c2pa_fixture = psds_by_id
                .get("PSDL-T012")
                .expect("fixture PSDL-T012 (C2PA) deve existir");
            assert_eq!(
                corr["psd_ref"]["declaration_digest"].as_str(),
                c2pa_fixture["declaration_digest"].as_str(),
                "declaration_digest de TAX-CORR-16 (C2PA) deve corresponder exatamente a PSDL-T012"
            );
            verified_tax_corrs += 1;
        } else {
            let target_pid = corr["catalog_protocol_id"]
                .as_str()
                .unwrap_or_else(|| panic!("correção taxonômica '{cid}' sem catalog_protocol_id"));
            let rec = h0_records.get(target_pid).unwrap_or_else(|| {
                panic!("correção taxonômica '{cid}' ({target_pid}) exige protocolo promovido a H0")
            });
            assert!(
                is_verified_psd_ref(&rec["psd_ref"]),
                "correção taxonômica '{cid}' ({target_pid}) exige psd_ref verificado"
            );
            verified_tax_corrs += 1;
        }
    }
    assert_eq!(
        verified_tax_corrs, 16,
        "Onda 3 H0 exige 16/16 correções taxonômicas (Seção 6) com PSD verificada"
    );

    // Verifica obrigatoriedade de UCF-I30 (FINALIZED + confirmação independente) e
    // UCF-I33..I34 (DENY_BY_OMISSION + quórum sob partição) nas 17 PSDs R4 da Onda 3
    for r4_psd_id in EXPECTED_WAVE3_R4_PSDS {
        let psd = psds_by_id
            .get(r4_psd_id)
            .unwrap_or_else(|| panic!("fixture R4 da Onda 3 ausente: '{r4_psd_id}'"));
        let finality = psd["semantic_claims"]["finality_semantics"]
            .as_str()
            .unwrap_or("");
        let failure = psd["semantic_claims"]["failure_semantics"]
            .as_str()
            .unwrap_or("");
        assert!(
            finality.contains("FINALIZED") && finality.contains("UCF-I30"),
            "PSD R4 '{r4_psd_id}' deve explicitar FINALIZED + confirmação independente (UCF-I30)"
        );
        assert!(
            failure.contains("DENY_BY_OMISSION")
                && failure.contains("quórum")
                && failure.contains("UCF-I33..I34"),
            "PSD R4 '{r4_psd_id}' deve explicitar DENY_BY_OMISSION + quórum sob partição (UCF-I33..I34)"
        );
    }

    // Verifica restrição explícita authcrypt de UCF-I38 em DIDComm (PSDL-T046)
    let didcomm_psd = psds_by_id
        .get("PSDL-T046")
        .expect("fixture PSDL-T046 (DIDComm) deve existir");
    assert_eq!(didcomm_psd["protocol_id"].as_str(), Some("UCF-ID-006"));
    let didcomm_identity = didcomm_psd["semantic_claims"]["identity_semantics"]
        .as_str()
        .unwrap_or("");
    assert!(
        didcomm_identity.contains("authcrypt") && didcomm_identity.contains("UCF-I38"),
        "PSDL-T046 (DIDComm) deve explicitar restrição authcrypt de UCF-I38"
    );

    // Onda 4: PSDs P8 (PSDL-T053..T061) explicitam AOS-PQC-TRANSITION-POLICY-v0.1 (2028-01-01),
    // VERIFIED_IN_SCOPE (UCF-I29) e proibição de authcrypt fora de DIDComm (UCF-I38)
    for p8_psd_id in EXPECTED_WAVE4_P8_PSDS {
        let psd = psds_by_id
            .get(p8_psd_id)
            .unwrap_or_else(|| panic!("fixture P8 da Onda 4 ausente: '{p8_psd_id}'"));
        let id_sem = psd["semantic_claims"]["identity_semantics"]
            .as_str()
            .unwrap_or("");
        assert!(
            id_sem.contains("AOS-PQC-TRANSITION-POLICY-v0.1") && id_sem.contains("2028-01-01"),
            "PSD P8 '{p8_psd_id}' deve referenciar AOS-PQC-TRANSITION-POLICY-v0.1 (2028-01-01)"
        );
        assert!(
            id_sem.contains("VERIFIED_IN_SCOPE") && id_sem.contains("UCF-I29"),
            "PSD P8 '{p8_psd_id}' deve explicitar VERIFIED_IN_SCOPE (UCF-I29)"
        );
        assert!(
            id_sem.contains("authcrypt")
                && id_sem.contains("DIDComm")
                && id_sem.contains("UCF-I38"),
            "PSD P8 '{p8_psd_id}' deve explicitar proibição de authcrypt fora de DIDComm (UCF-I38)"
        );
    }

    // Onda 4: PSDs UCF-P2P (PSDL-T076..T084) explicitam finality_profile (UCF-I30) e safe_level_available sem invenção
    for p2p_psd_id in EXPECTED_WAVE4_P2P_PSDS {
        let psd = psds_by_id
            .get(p2p_psd_id)
            .unwrap_or_else(|| panic!("fixture UCF-P2P da Onda 4 ausente: '{p2p_psd_id}'"));
        let finality = psd["semantic_claims"]["finality_semantics"]
            .as_str()
            .unwrap_or("");
        let expected_safe = if p2p_psd_id == "PSDL-T084" {
            "safe_level_available=true"
        } else {
            "safe_level_available=false"
        };
        assert!(
            finality.contains("finality_profile")
                && finality.contains("UCF-I30")
                && finality.contains("FINALIZED")
                && finality.contains(expected_safe),
            "PSD UCF-P2P '{p2p_psd_id}' deve explicitar finality_profile, FINALIZED (UCF-I30) e {expected_safe}"
        );
    }

    // Onda 5A: PSDs R3 (PSDL-T085..T098) explicitam FINALIZED e confirmação independente (UCF-I30)
    for r3_psd_id in EXPECTED_WAVE5A_R3_PSDS {
        let psd = psds_by_id
            .get(r3_psd_id)
            .unwrap_or_else(|| panic!("fixture R3 da Onda 5A ausente: '{r3_psd_id}'"));
        let finality = psd["semantic_claims"]["finality_semantics"]
            .as_str()
            .unwrap_or("");
        assert!(
            finality.contains("FINALIZED") && finality.contains("UCF-I30"),
            "PSD R3 '{r3_psd_id}' da Onda 5A deve explicitar FINALIZED e confirmação independente (UCF-I30)"
        );
    }

    // Onda 5A: PSDs UCF-P2P R2 (PSDL-T113..T124) explicitam finality_profile (UCF-I30) e safe_level_available=false sem invenção
    for p2p_psd_id in EXPECTED_WAVE5A_P2P_R2_PSDS {
        let psd = psds_by_id
            .get(p2p_psd_id)
            .unwrap_or_else(|| panic!("fixture UCF-P2P R2 da Onda 5A ausente: '{p2p_psd_id}'"));
        let finality = psd["semantic_claims"]["finality_semantics"]
            .as_str()
            .unwrap_or("");
        assert!(
            finality.contains("finality_profile")
                && finality.contains("UCF-I30")
                && finality.contains("safe_level_available=false"),
            "PSD UCF-P2P R2 '{p2p_psd_id}' da Onda 5A deve declarar finality_profile (UCF-I30) e safe_level_available=false"
        );
    }

    // Onda 5: desambiguação explícita Syslog RFC 5424 (UCF-OBS-004 / PSDL-T127 vs UCF-MSG-007 / PSDL-T128)
    let obs_syslog = psds_by_id
        .get("PSDL-T127")
        .expect("fixture PSDL-T127 (UCF-OBS-004) deve existir");
    let msg_syslog = psds_by_id
        .get("PSDL-T128")
        .expect("fixture PSDL-T128 (UCF-MSG-007) deve existir");
    assert_eq!(obs_syslog["protocol_id"].as_str(), Some("UCF-OBS-004"));
    assert_eq!(msg_syslog["protocol_id"].as_str(), Some("UCF-MSG-007"));
    assert_ne!(
        obs_syslog["declaration_digest"].as_str(),
        msg_syslog["declaration_digest"].as_str(),
        "UCF-OBS-004 e UCF-MSG-007 devem manter declaration_digest distintos"
    );
    assert!(
        obs_syslog["epistemic_boundary"]["does_not_prove"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| {
                v.as_str()
                    == Some("SYSLOG_OBS_EVENT_TRANSMISSION_DOES_NOT_PROVE_EXTERNAL_EFFECT_FINALITY")
            }) && arr.iter().any(|v| {
                v.as_str() == Some("SYSLOG_OBSERVABILITY_LOG_IS_AUXILIARY_EVIDENCE_ONLY")
            })),
        "PSDL-T127 (UCF-OBS-004) deve explicitar que log/telemetria jamais substitui confirmação de efeito"
    );
    assert!(
        msg_syslog["epistemic_boundary"]["does_not_prove"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| {
                v.as_str()
                    == Some("SYSLOG_RFC5425_TLS_TRANSPORT_NEVER_SUBSTITUTES_EFFECT_CONFIRMATION")
            })),
        "PSDL-T128 (UCF-MSG-007) deve explicitar que transporte de log jamais substitui confirmação de efeito"
    );

    // Onda 5: preservação integral de IMPLEMENTATION_NOT_AUTHORIZED, FIXTURE_GENERATION_NOT_AUTHORIZED e FREEZE_NOT_AUTHORIZED
    assert_eq!(
        catalog["epistemic_header"]["implementation_lock"].as_str(),
        Some("IMPLEMENTATION_NOT_AUTHORIZED")
    );
    assert_eq!(
        catalog["epistemic_header"]["freeze_lock"].as_str(),
        Some("FREEZE_NOT_AUTHORIZED")
    );
    assert_eq!(
        psdl_fixtures["epistemic_locks"]["implementation"].as_str(),
        Some("IMPLEMENTATION_NOT_AUTHORIZED")
    );
    assert_eq!(
        psdl_fixtures["epistemic_locks"]["freeze"].as_str(),
        Some("FREEZE_NOT_AUTHORIZED")
    );
    let s0_s9_report =
        load_json("../../docs/contracts/AOS-UCF-S0-S9-HOMOLOGATION-REPORT-v0.1.json");
    assert_eq!(
        s0_s9_report["gates"]["fixture_generation"].as_str(),
        Some("FIXTURE_GENERATION_NOT_AUTHORIZED"),
        "trava FIXTURE_GENERATION_NOT_AUTHORIZED deve permanecer preservada em AOS-UCF-S0-S9-HOMOLOGATION-REPORT-v0.1.json"
    );
    let adapter_iface =
        load_json("../../docs/contracts/ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json");
    assert_eq!(
        adapter_iface["epistemic_discipline"]["fixture_generation_lock"].as_str(),
        Some("FIXTURE_GENERATION_NOT_AUTHORIZED"),
        "trava FIXTURE_GENERATION_NOT_AUTHORIZED deve permanecer preservada em ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json"
    );

    // Verifica fechamento de 100% dos 5 casos IoT/Telemetria (IOT-TEL-001..005) em H0
    for case in catalog["iot_telemetry_cases"].as_array().unwrap() {
        let cid = case["case_id"].as_str().unwrap();
        for pid_val in case["protocol_ids"].as_array().unwrap() {
            let pid = pid_val.as_str().unwrap();
            assert!(
                h0_records.contains_key(pid),
                "caso IoT/Telemetria '{cid}' exige protocolo '{pid}' promovido a H0"
            );
        }
    }

    // Verifica fechamento de 100% dos 3 casos de integração externa (EXT-INT-001..003) em H0
    for case in catalog["external_integration_cases"].as_array().unwrap() {
        let cid = case["case_id"].as_str().unwrap();
        for pid_val in case["protocol_ids"].as_array().unwrap() {
            let pid = pid_val.as_str().unwrap();
            assert!(
                h0_records.contains_key(pid),
                "caso de integração externa '{cid}' exige protocolo '{pid}' promovido a H0"
            );
        }
    }

    // Verifica inauguração de H0 nas 11/11 famílias canônicas do catálogo (nenhuma família zerada)
    for (family, _) in EXPECTED_FAMILY_COUNTS {
        assert!(
            h0_families.contains(family),
            "família '{family}' permanece zerada em H0 após a Onda 2"
        );
    }

    // Verifica matriz de costura cross_layer_bindings na raiz (Handshake v0.2 + Hardware Evidence Schema)
    let bindings = catalog
        .get("cross_layer_bindings")
        .expect("catálogo canônico deve declarar cross_layer_bindings");
    assert_eq!(
        bindings["handshake_v0_2"]["psd_gate_invariant"].as_str(),
        Some("H-SA-I02")
    );
    assert_eq!(
        bindings["hardware_evidence_schema"]["envelope_type"].as_str(),
        Some("NETWORK_EVIDENCE_ENVELOPE")
    );
}

#[test]
fn rejects_adversarial_mutations_fail_closed() {
    let schema = load_json(SCHEMA_REL_PATH);
    let catalog = load_json(CATALOG_REL_PATH);

    // 1. Campo desconhecido na raiz
    let mut extra_root = catalog.clone();
    extra_root["campo_extra_proibido"] = json!(true);
    assert!(
        validate_catalog_semantics(&schema, &extra_root).is_err(),
        "campo desconhecido na raiz deve falhar fechado"
    );

    // 2. ID duplicado mantendo 138 entradas
    let mut dup_id = catalog.clone();
    dup_id["protocols"][1]["protocol_id"] = json!("UCF-NET-001");
    assert!(
        validate_catalog_semantics(&schema, &dup_id).is_err(),
        "protocol_id duplicado deve falhar fechado"
    );

    // 3. Omissão de um dos 16 campos obrigatórios
    let mut missing_field = catalog.clone();
    missing_field["protocols"][0]
        .as_object_mut()
        .unwrap()
        .remove("known_limitations");
    assert!(
        validate_catalog_semantics(&schema, &missing_field).is_err(),
        "omissão de campo obrigatório no registro deve falhar fechado"
    );

    // 4. Promoção indevida de ProtocolIdentity para ArkheAuthority
    let mut forged_auth = catalog.clone();
    forged_auth["protocols"][0]["authority_binding"]["grants_arkhe_authority"] = json!(true);
    assert!(
        validate_catalog_semantics(&schema, &forged_auth).is_err(),
        "concessão implícita de ArkheAuthority deve falhar fechado"
    );

    // 5. Promoção indevida de ACKNOWLEDGED para VERIFIED
    let mut forged_ack = catalog.clone();
    forged_ack["homologation_model"]["confirmation_chain"]["ack_auto_promotes_to_verified"] =
        json!(true);
    assert!(
        validate_catalog_semantics(&schema, &forged_ack).is_err(),
        "ACKNOWLEDGED -> VERIFIED automático deve falhar fechado"
    );

    // 6. Remoção de trava IMPLEMENTATION_NOT_AUTHORIZED / FREEZE_NOT_AUTHORIZED
    let mut forged_lock = catalog.clone();
    forged_lock["epistemic_header"]["implementation_lock"] = json!("IMPLEMENTATION_AUTHORIZED");
    assert!(
        validate_catalog_semantics(&schema, &forged_lock).is_err(),
        "remoção de IMPLEMENTATION_NOT_AUTHORIZED deve falhar fechado"
    );

    // 7. Colapso de IDENTITY_BINDING_RECORD em caso IoT
    let mut forged_iot = catalog.clone();
    forged_iot["iot_telemetry_cases"][0]["collapses_identity_binding"] = json!(true);
    assert!(
        validate_catalog_semantics(&schema, &forged_iot).is_err(),
        "colapso de IDENTITY_BINDING_RECORD em caso IoT deve falhar fechado"
    );

    // 8. Colapso de AOS-CAUSALITY-001 em caso IoT
    let mut forged_causality = catalog.clone();
    forged_causality["iot_telemetry_cases"][2]["collapses_causality"] = json!(true);
    assert!(
        validate_catalog_semantics(&schema, &forged_causality).is_err(),
        "colapso de AOS-CAUSALITY-001 em caso IoT deve falhar fechado"
    );

    // 9. Remoção de requisito UCF-REQ-015
    let mut missing_req = catalog.clone();
    missing_req["universal_adapter_requirements"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(
        validate_catalog_semantics(&schema, &missing_req).is_err(),
        "omissão de UCF-REQ-015 deve falhar fechado"
    );

    // 10. Adulteração da matriz H0–H5 (remover H5 de EV-H-13)
    let mut forged_h5 = catalog.clone();
    forged_h5["homologation_model"]["evidence_matrix"][12]["H5"] = json!(false);
    assert!(
        validate_catalog_semantics(&schema, &forged_h5).is_err(),
        "adulteração da matriz de 13 evidências H0–H5 deve falhar fechado"
    );
}

#[test]
fn rejects_r2_r4_homologation_without_valid_psd_ref() {
    let schema = load_json(SCHEMA_REL_PATH);
    let catalog = load_json(CATALOG_REL_PATH);

    // Verifica presença estrutural da regra condicional H-SA-I02 em ProtocolRecord.allOf
    let protocol_record = &schema["$defs"]["ProtocolRecord"];
    let has_h_sa_i02 = protocol_record["allOf"]
        .as_array()
        .is_some_and(|rules| rules.iter().any(|r| r["x-aos-rule-id"] == "H-SA-I02"));
    assert!(
        has_h_sa_i02,
        "ProtocolRecord.allOf deve declarar explicitamente a regra condicional H-SA-I02"
    );

    // Localiza um protocolo R2–R4 (ex.: UCF-NET-001) e um estritamente R0–R1 (ex.: UCF-NET-012)
    // para testar a regra condicional H-SA-I02 sintetizando PENDING_PSD em clones mutados
    let protocols = catalog["protocols"].as_array().unwrap();
    let sample_r2_idx = protocols
        .iter()
        .position(has_r2_to_r4)
        .expect("catálogo deve conter protocolo R2–R4");
    let sample_r0_r1_idx = protocols
        .iter()
        .position(|p| !has_r2_to_r4(p))
        .expect("catálogo deve conter protocolo estritamente R0–R1");

    // 1. Promoção de R2–R4 para todos os 7 estados H0..H5 mantendo PENDING_PSD viola H-SA-I02
    for state in HOMOLOGATION_PROMOTED_STATES {
        let stage = expected_stage_for_conformance_state(state).unwrap();
        let mut pending_promoted = catalog.clone();
        pending_promoted["protocols"][sample_r2_idx]["psd_ref"] = json!({"status": "PENDING_PSD"});
        pending_promoted["protocols"][sample_r2_idx]["conformance_state"] = json!(state);
        pending_promoted["protocols"][sample_r2_idx]["homologation_evidence"] = json!({
            "achieved_stage": stage,
            "evidence_ids": ["EV-H-01", "EV-H-02", "EV-H-13"],
            "artifact_ref": format!("psdl://invalid#{stage}"),
            "artifact_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
        });
        assert!(
            validate_against_schema(&schema, &schema, &pending_promoted, "$").is_err(),
            "schema deve rejeitar fail-closed protocolo R2–R4 em '{state}' ({stage}) com PENDING_PSD (H-SA-I02)"
        );
        assert!(
            validate_catalog_semantics(&schema, &pending_promoted).is_err(),
            "validador semântico deve rejeitar protocolo R2–R4 em '{state}' ({stage}) com PENDING_PSD (H-SA-I02)"
        );
    }

    // 2. Positivo: protocolo estritamente R0–R1 em H0 com evidência H0 e PENDING_PSD não é bloqueado por H-SA-I02
    let mut promoted_r0_r1 = catalog.clone();
    promoted_r0_r1["protocols"][sample_r0_r1_idx]["psd_ref"] = json!({"status": "PENDING_PSD"});
    promoted_r0_r1["protocols"][sample_r0_r1_idx]["conformance_state"] = json!("DISCOVERED");
    promoted_r0_r1["protocols"][sample_r0_r1_idx]["homologation_evidence"] = json!({
        "achieved_stage": "H0",
        "evidence_ids": ["EV-H-01", "EV-H-02", "EV-H-13"],
        "artifact_ref": "docs/contracts/r0-r1-h0-evidence.json",
        "artifact_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222"
    });
    validate_catalog_semantics(&schema, &promoted_r0_r1).unwrap_or_else(|err| {
        panic!("protocolo estritamente R0–R1 promovido para H0 com evidência H0 deveria ser aceito: {err}")
    });

    // 3. Positivo: estados operacionais de contenção (QUARANTINED/DEGRADED/UNAVAILABLE) em R2–R4 com PENDING_PSD não são bloqueados por H-SA-I02
    for containment_state in ["QUARANTINED", "DEGRADED", "UNAVAILABLE"] {
        let mut contained_r2 = catalog.clone();
        contained_r2["protocols"][sample_r2_idx]["psd_ref"] = json!({"status": "PENDING_PSD"});
        contained_r2["protocols"][sample_r2_idx]["conformance_state"] = json!(containment_state);
        contained_r2["protocols"][sample_r2_idx]
            .as_object_mut()
            .unwrap()
            .remove("homologation_evidence");
        validate_catalog_semantics(&schema, &contained_r2).unwrap_or_else(|err| {
            panic!(
                "transição de contenção '{containment_state}' em R2–R4 com PENDING_PSD deveria ser aceita: {err}"
            )
        });
    }

    // 4. Adulteração de declaration_digest de um protocolo H0 (UCF-NET-001) deve falhar fechado
    let mut bad_digest = catalog.clone();
    bad_digest["protocols"][0]["psd_ref"]["declaration_digest"] = json!("sha256:not-a-valid-hex");
    assert!(
        validate_against_schema(&schema, &schema, &bad_digest, "$").is_err(),
        "declaration_digest malformado em protocolo H0 deve falhar fechado"
    );

    // 5. Digest zerado (placeholder) em declaration_digest deve falhar fechado na validação semântica
    let mut zero_digest = catalog.clone();
    zero_digest["protocols"][0]["psd_ref"]["declaration_digest"] =
        json!("sha256:0000000000000000000000000000000000000000000000000000000000000000");
    assert!(
        validate_catalog_semantics(&schema, &zero_digest).is_err(),
        "declaration_digest zerado (placeholder) deve falhar fechado"
    );

    // 6. Remoção de psd_ref de um protocolo R2–R4 em H0 deve falhar fechado
    let mut missing_psd = catalog.clone();
    missing_psd["protocols"][0]
        .as_object_mut()
        .unwrap()
        .remove("psd_ref");
    assert!(
        validate_catalog_semantics(&schema, &missing_psd).is_err(),
        "remoção de psd_ref em protocolo R2–R4 em H0 deve falhar fechado"
    );

    // 7. Promoção de conformance_state sem artefato de evidência (homologation_evidence) deve falhar fechado
    let mut missing_evidence = catalog.clone();
    missing_evidence["protocols"][0]
        .as_object_mut()
        .unwrap()
        .remove("homologation_evidence");
    assert!(
        validate_against_schema(&schema, &schema, &missing_evidence, "$").is_err(),
        "schema deve rejeitar promoção de conformance_state sem homologation_evidence"
    );
    assert!(
        validate_catalog_semantics(&schema, &missing_evidence).is_err(),
        "validador semântico deve rejeitar promoção de conformance_state sem homologation_evidence"
    );

    // 8. Evidência H0 incompleta (sem EV-H-13) deve falhar fechado
    let mut incomplete_evidence = catalog.clone();
    incomplete_evidence["protocols"][0]["homologation_evidence"]["evidence_ids"] =
        json!(["EV-H-01", "EV-H-02"]);
    assert!(
        validate_catalog_semantics(&schema, &incomplete_evidence).is_err(),
        "evidência H0 sem EV-H-13 deve falhar fechado"
    );

    // 9. Mutação que colapsa C2PA (TAX-CORR-16) para protocolo de transporte deve falhar fechado
    let c2pa_idx = catalog["taxonomic_corrections"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| c["correction_id"] == "TAX-CORR-16")
        .expect("TAX-CORR-16 deve existir");

    let mut collapsed_c2pa = catalog.clone();
    collapsed_c2pa["taxonomic_corrections"][c2pa_idx]["catalog_protocol_id"] = json!("UCF-NET-001");
    assert!(
        validate_against_schema(&schema, &schema, &collapsed_c2pa, "$").is_err(),
        "schema deve rejeitar colapso de C2PA para protocolo de transporte"
    );
    assert!(
        validate_catalog_semantics(&schema, &collapsed_c2pa).is_err(),
        "validador semântico deve rejeitar colapso de C2PA para protocolo de transporte"
    );

    // 10. Mutação que desvincula C2PA de AOS-PROVENANCE-001 ou remove PSDL-T012 deve falhar fechado
    let mut detached_c2pa = catalog.clone();
    detached_c2pa["taxonomic_corrections"][c2pa_idx]["external_contract_ref"] =
        json!("AOS-NET-001");
    assert!(
        validate_against_schema(&schema, &schema, &detached_c2pa, "$").is_err(),
        "C2PA desvinculado de AOS-PROVENANCE-001 deve falhar fechado"
    );

    let mut c2pa_without_psd = catalog.clone();
    c2pa_without_psd["taxonomic_corrections"][c2pa_idx]
        .as_object_mut()
        .unwrap()
        .remove("psd_ref");
    assert!(
        validate_against_schema(&schema, &schema, &c2pa_without_psd, "$").is_err(),
        "TAX-CORR-16 (C2PA) sem psd_ref PSDL-T012 deve falhar fechado"
    );
}

#[test]
fn rejects_single_char_tampering_in_catalog_psdl_digests_fail_closed() {
    let catalog = load_json(CATALOG_REL_PATH);
    let fixtures = load_json(PSDL_FIXTURES_REL_PATH);

    validate_catalog_psdl_fixture_cross_refs(&catalog, &fixtures)
        .expect("catálogo canônico deve reconciliar 139/139 digests com as fixtures PSDL");

    // 1. Adulteração de 1 caractere em cada um dos 138 protocolos H0 (PSDL-T001..T011, PSDL-T013..T139) falha fechado
    let protocols = catalog["protocols"].as_array().unwrap();
    let mut tampered_protocols = 0usize;
    for (idx, rec) in protocols.iter().enumerate() {
        if let Some(orig_digest) = rec["psd_ref"]
            .get("declaration_digest")
            .and_then(Value::as_str)
        {
            let mut mutated = catalog.clone();
            mutated["protocols"][idx]["psd_ref"]["declaration_digest"] =
                json!(flip_last_hex_char(orig_digest));
            let err = validate_catalog_psdl_fixture_cross_refs(&mutated, &fixtures)
                .expect_err("adulteração de 1 caractere em declaration_digest deve falhar fechado");
            assert!(
                err.contains("divergência de declaration_digest"),
                "mensagem inesperada: {err}"
            );
            tampered_protocols += 1;
        }
    }
    assert_eq!(tampered_protocols, 138);

    // 2. Adulteração de 1 caractere em TAX-CORR-16 (C2PA / PSDL-T012) falha fechado
    let c2pa_idx = catalog["taxonomic_corrections"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| c["correction_id"] == "TAX-CORR-16")
        .expect("TAX-CORR-16 deve existir");
    let orig_c2pa_digest = catalog["taxonomic_corrections"][c2pa_idx]["psd_ref"]
        ["declaration_digest"]
        .as_str()
        .unwrap();
    let mut mutated_c2pa = catalog.clone();
    mutated_c2pa["taxonomic_corrections"][c2pa_idx]["psd_ref"]["declaration_digest"] =
        json!(flip_last_hex_char(orig_c2pa_digest));
    let err_c2pa = validate_catalog_psdl_fixture_cross_refs(&mutated_c2pa, &fixtures)
        .expect_err("adulteração de 1 caractere em TAX-CORR-16 (PSDL-T012) deve falhar fechado");
    assert!(
        err_c2pa.contains("divergência de declaration_digest"),
        "mensagem inesperada: {err_c2pa}"
    );

    // 3. Referência a psd_id inexistente nas fixtures falha fechado
    let mut unknown_psd = catalog.clone();
    unknown_psd["protocols"][0]["psd_ref"]["psd_id"] = json!("PSDL-T999");
    let err_unknown = validate_catalog_psdl_fixture_cross_refs(&unknown_psd, &fixtures)
        .expect_err("psd_id inexistente nas fixtures deve falhar fechado");
    assert!(
        err_unknown.contains("não existe em ARKHE-OS-PSDL-FIXTURES-v0.1.json"),
        "mensagem inesperada: {err_unknown}"
    );

    // 4. Adulteração de 1 caractere no declaration_digest de uma fixture PSDL falha fechado
    let orig_fixture_digest = fixtures["positive_psds"][3]["declaration_digest"]
        .as_str()
        .unwrap();
    let mut drifted_fixture = fixtures.clone();
    drifted_fixture["positive_psds"][3]["declaration_digest"] =
        json!(flip_last_hex_char(orig_fixture_digest));
    let err_fixture = validate_catalog_psdl_fixture_cross_refs(&catalog, &drifted_fixture)
        .expect_err("adulteração de declaration_digest em fixture PSDL deve falhar fechado");
    assert!(
        err_fixture.contains("divergência de declaration_digest"),
        "mensagem inesperada: {err_fixture}"
    );
}

#[test]
fn validates_pqc_transition_ref_on_all_17_p8_and_ucf_id_protocols_fail_closed() {
    let schema = load_json(SCHEMA_REL_PATH);
    let catalog = load_json(CATALOG_REL_PATH);

    assert_eq!(
        schema["x-aos-contract"]["immutable_contract_refs"]["pqc_transition_policy"],
        "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
    );

    let protocols = catalog["protocols"].as_array().unwrap();
    let mut p8_or_id_indices = Vec::new();
    for (idx, rec) in protocols.iter().enumerate() {
        let is_p8 = rec["layer"].as_str() == Some("P8");
        let is_ucf_id = rec["domain"].as_str() == Some("UCF-ID");
        if is_p8 || is_ucf_id {
            p8_or_id_indices.push(idx);
            let pqc = rec
                .get("pqc_transition_ref")
                .expect("protocolo P8/UCF-ID-* deve declarar pqc_transition_ref");
            assert_eq!(pqc["policy_id"], "AOS-PQC-TRANSITION-POLICY-v0.1");
            assert_eq!(pqc["cutoff_date"], "2028-01-01");
            assert_eq!(
                pqc["ecc_sub_384_impact"]["post_cutoff_sign_policy"],
                "ED25519_SIGN_DISALLOWED_POST_2028"
            );
            assert_eq!(
                pqc["ecc_sub_384_impact"]["post_cutoff_verify_mode"],
                "legacy-use"
            );
            assert_eq!(
                pqc["ecc_sub_384_impact"]["post_cutoff_verify_requirement"],
                "legacy-provenance"
            );
            let std_ids = &pqc["standard_identifiers"];
            for prof in ["ED25519", "ML_DSA_65", "HYBRID_ED25519_ML_DSA_65"] {
                for key in ["oid", "iana", "cyclonedx"] {
                    let val = std_ids[prof][key].as_str().unwrap_or("");
                    assert!(
                        !val.trim().is_empty(),
                        "{}: standard_identifiers.{prof}.{key} obrigatório",
                        rec["protocol_id"]
                    );
                }
            }
        }
    }
    assert_eq!(
        p8_or_id_indices.len(),
        17,
        "esperados exatamente 17 protocolos P8/UCF-ID-* com pqc_transition_ref"
    );

    // Negativo 1: remover pqc_transition_ref de um protocolo P8/UCF-ID-* deve falhar fechado no schema
    let target_idx = p8_or_id_indices[0];
    let mut missing_pqc = catalog.clone();
    missing_pqc["protocols"][target_idx]
        .as_object_mut()
        .unwrap()
        .remove("pqc_transition_ref");
    assert!(
        validate_against_schema(&schema, &schema, &missing_pqc, "$").is_err(),
        "remoção de pqc_transition_ref em protocolo P8/UCF-ID-* deve falhar fechado"
    );

    // Negativo 2: remover oid, iana ou cyclonedx de standard_identifiers deve falhar fechado no schema
    for (prof, key) in [
        ("ED25519", "oid"),
        ("ML_DSA_65", "iana"),
        ("HYBRID_ED25519_ML_DSA_65", "cyclonedx"),
    ] {
        let mut mutated = catalog.clone();
        mutated["protocols"][target_idx]["pqc_transition_ref"]["standard_identifiers"][prof]
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert!(
            validate_against_schema(&schema, &schema, &mutated, "$").is_err(),
            "remoção de standard_identifiers.{prof}.{key} deve falhar fechado"
        );
    }

    // Negativo 3: alterar cutoff_date para fora de 2028-01-01 deve falhar fechado
    let mut bad_cutoff = catalog.clone();
    bad_cutoff["protocols"][target_idx]["pqc_transition_ref"]["cutoff_date"] = json!("2029-01-01");
    assert!(
        validate_against_schema(&schema, &schema, &bad_cutoff, "$").is_err(),
        "cutoff_date != 2028-01-01 deve falhar fechado"
    );
}

#[test]
fn validates_external_integration_cases_under_aos_intent_001_fail_closed() {
    let schema = load_json(SCHEMA_REL_PATH);
    let catalog = load_json(CATALOG_REL_PATH);

    // 1. Validação positiva: 3 casos fechados (EXT-INT-001..003) sob AOS-INTENT-001
    validate_against_schema(&schema, &schema, &catalog, "$").expect(
        "catálogo canônico com external_integration_cases deve satisfazer o schema Draft 2020-12",
    );
    validate_catalog_semantics(&schema, &catalog).expect(
        "catálogo canônico com external_integration_cases deve satisfazer validação semântica",
    );

    let ext_cases = catalog["external_integration_cases"]
        .as_array()
        .expect("external_integration_cases deve ser array");
    assert_eq!(ext_cases.len(), 3);

    let expected_cases: [(&str, &str, &[&str]); 3] = [
        (
            "EXT-INT-001",
            "PAYMENT_GATEWAY",
            &["UCF-API-002", "UCF-API-005", "UCF-FIN-002"],
        ),
        (
            "EXT-INT-002",
            "FISCAL_PROVIDER_BR",
            &["UCF-API-002", "UCF-API-010", "UCF-API-011"],
        ),
        (
            "EXT-INT-003",
            "SOCIAL_POSTING_API",
            &["UCF-API-002", "UCF-API-005", "UCF-MSG-009"],
        ),
    ];

    let h0_ids: BTreeSet<&str> = catalog["protocols"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["conformance_state"].as_str() == Some("DISCOVERED"))
        .filter_map(|p| p["protocol_id"].as_str())
        .collect();
    assert_eq!(
        catalog["protocols"].as_array().unwrap().len(),
        138,
        "contagem canônica de 138 protocolos deve permanecer intacta"
    );

    for (idx, (exp_id, exp_domain, exp_pids)) in expected_cases.iter().enumerate() {
        let case = &ext_cases[idx];
        assert_eq!(case["case_id"].as_str(), Some(*exp_id));
        assert_eq!(case["domain"].as_str(), Some(*exp_domain));
        let actual_pids: Vec<&str> = case["protocol_ids"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(actual_pids.as_slice(), *exp_pids);
        for pid in actual_pids {
            assert!(
                h0_ids.contains(pid),
                "caso externo '{exp_id}' referencia protocolo '{pid}' fora de H0"
            );
        }
    }

    // Negativo (a): ack_implies_finalized_or_published = true deve falhar fechado
    let mut forged_ack = catalog.clone();
    forged_ack["external_integration_cases"][0]["ack_implies_finalized_or_published"] = json!(true);
    assert!(
        validate_against_schema(&schema, &schema, &forged_ack, "$").is_err(),
        "schema deve rejeitar ack_implies_finalized_or_published = true"
    );
    assert!(
        validate_catalog_semantics(&schema, &forged_ack).is_err(),
        "validador semântico deve rejeitar ack_implies_finalized_or_published = true"
    );

    // Negativo (b): retry_policy = "BLIND_RETRY" deve falhar fechado
    let mut forged_retry = catalog.clone();
    forged_retry["external_integration_cases"][1]["retry_policy"] = json!("BLIND_RETRY");
    assert!(
        validate_against_schema(&schema, &schema, &forged_retry, "$").is_err(),
        "schema deve rejeitar retry_policy = BLIND_RETRY"
    );
    assert!(
        validate_catalog_semantics(&schema, &forged_retry).is_err(),
        "validador semântico deve rejeitar retry_policy = BLIND_RETRY"
    );

    // Negativo (c): requires_k_idem_and_outbox = false ou enforces_rate_limits = false deve falhar fechado
    let mut forged_outbox = catalog.clone();
    forged_outbox["external_integration_cases"][0]["requires_k_idem_and_outbox"] = json!(false);
    assert!(
        validate_against_schema(&schema, &schema, &forged_outbox, "$").is_err(),
        "schema deve rejeitar requires_k_idem_and_outbox = false"
    );
    assert!(
        validate_catalog_semantics(&schema, &forged_outbox).is_err(),
        "validador semântico deve rejeitar requires_k_idem_and_outbox = false"
    );

    let mut forged_rate_limit = catalog.clone();
    forged_rate_limit["external_integration_cases"][2]["enforces_rate_limits"] = json!(false);
    assert!(
        validate_against_schema(&schema, &schema, &forged_rate_limit, "$").is_err(),
        "schema deve rejeitar enforces_rate_limits = false"
    );
    assert!(
        validate_catalog_semantics(&schema, &forged_rate_limit).is_err(),
        "validador semântico deve rejeitar enforces_rate_limits = false"
    );

    // Negativo (d): collapses_identity_binding = true / collapses_causality = true / grants_arkhe_authority = true deve falhar fechado
    for (idx, field) in [
        (0usize, "collapses_identity_binding"),
        (1usize, "collapses_causality"),
        (2usize, "grants_arkhe_authority"),
    ] {
        let mut forged = catalog.clone();
        forged["external_integration_cases"][idx][field] = json!(true);
        assert!(
            validate_against_schema(&schema, &schema, &forged, "$").is_err(),
            "schema deve rejeitar {field} = true em external_integration_cases[{idx}]"
        );
        assert!(
            validate_catalog_semantics(&schema, &forged).is_err(),
            "validador semântico deve rejeitar {field} = true em external_integration_cases[{idx}]"
        );
    }

    // Negativo extra: remoção da seção external_integration_cases deve falhar fechado
    let mut missing_section = catalog.clone();
    missing_section
        .as_object_mut()
        .unwrap()
        .remove("external_integration_cases");
    assert!(
        validate_against_schema(&schema, &schema, &missing_section, "$").is_err(),
        "schema deve rejeitar remoção de external_integration_cases"
    );
    assert!(
        validate_catalog_semantics(&schema, &missing_section).is_err(),
        "validador semântico deve rejeitar remoção de external_integration_cases"
    );

    // Negativo extra: omissão de 1 registro, case_id duplicado/fora de faixa e protocol_id inexistente falham fechado
    let mut only_two = catalog.clone();
    only_two["external_integration_cases"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(
        validate_against_schema(&schema, &schema, &only_two, "$").is_err(),
        "external_integration_cases com menos de 3 itens deve falhar fechado no schema"
    );
    assert!(
        validate_catalog_semantics(&schema, &only_two).is_err(),
        "external_integration_cases com menos de 3 itens deve falhar fechado na semântica"
    );

    let mut dup_case = catalog.clone();
    dup_case["external_integration_cases"][1]["case_id"] = json!("EXT-INT-001");
    assert!(
        validate_catalog_semantics(&schema, &dup_case).is_err(),
        "case_id duplicado em external_integration_cases deve falhar fechado"
    );

    let mut bad_case_id = catalog.clone();
    bad_case_id["external_integration_cases"][0]["case_id"] = json!("EXT-INT-004");
    assert!(
        validate_against_schema(&schema, &schema, &bad_case_id, "$").is_err(),
        "case_id fora de EXT-INT-001..003 deve falhar fechado no schema"
    );

    let mut unknown_pid = catalog.clone();
    unknown_pid["external_integration_cases"][0]["protocol_ids"] = json!(["UCF-API-999"]);
    assert!(
        validate_catalog_semantics(&schema, &unknown_pid).is_err(),
        "protocol_id inexistente em external_integration_cases deve falhar fechado"
    );
}
