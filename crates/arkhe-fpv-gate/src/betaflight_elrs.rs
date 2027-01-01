//! Parser estrito F0.1 e auditor determinístico de `Betaflight diff all` e `EdgeTX`/`ExpressLRS`.
//!
//! Fecha integralmente os desvios *fail-open* `BF-BYPASS-01..03` e `ELRS-BYPASS-04`:
//! - Semântica *last-write-wins* por `uart_id` (`serial`) e `slot_index` (`aux`);
//! - Rejeição *fail-closed* (`AuditErrorCode::BfParseError`) de diretivas malformadas,
//!   BOM UTF-8, entrada vazia e strings fora de Unicode NFC;
//! - Rejeição *fail-closed* (`AuditErrorCode::ElrsDuplicateKey`) de chaves JSON duplicadas
//!   e colisões *case-insensitive* ou de espaços em perfis `EdgeTX`/`ExpressLRS`, sem jamais
//!   copiar ou registrar segredos de `binding_phrase` em texto claro.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use usf_contracts::canon::{from_strict_json, parse_strict_json_value, validate_nfc};
use usf_contracts::error::UsfContractError;

use crate::{
    AuditErrorCode, AuditFinding, AuditSeverity, AuxRule, BetaflightAuditInput,
    BetaflightDiffPolicy, BetaflightSummary, ElrsProfileInput, ElrsRadioPolicy, ElrsSummary,
    FlightAuditError, FlightConfigAuditResult, ParsedBetaflightDiff, SerialPortConfig,
    BETAFLIGHT_AUX1_CHANNEL_INDEX, BETAFLIGHT_MODE_ANGLE_ID, BETAFLIGHT_MODE_ARM_ID,
    BETAFLIGHT_VBAT_MIN_CELL_CENTIVOLTS, BETAFLIGHT_VBAT_MIN_CELL_MAX_CENTIVOLTS,
    BETAFLIGHT_VBAT_WARNING_CELL_CENTIVOLTS, BETAFLIGHT_VBAT_WARNING_CELL_MAX_CENTIVOLTS,
};

const PLAINTEXT_SECRET_KEYS: &[&str] = &[
    "binding_phrase",
    "binding_phrase_plain",
    "binding_phrase_plaintext",
    "bind_phrase",
    "elrs_binding_phrase",
];

/// Faz o parsing estrito F0.1 de um backup textual `Betaflight diff all`.
///
/// Aplica *last-write-wins* por `uart_id` (diretiva `serial`) e por `slot_index`
/// (diretiva `aux`), rejeitando *fail-closed* (`AuditErrorCode::BfParseError`)
/// entrada vazia, BOM UTF-8, strings fora de NFC e qualquer diretiva reconhecida
/// malformada (`serial`, `aux`, `feature`, `map`, `set` ou `# arkhe-audit:`).
pub fn parse_betaflight_diff_strict(
    diff_text: &str,
) -> Result<ParsedBetaflightDiff, FlightAuditError> {
    if diff_text.starts_with('\u{FEFF}') {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            "BOM UTF-8 proibido em backup Betaflight diff all sob perfil F0.1.",
        ));
    }
    if diff_text.trim().is_empty() {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            "Backup Betaflight diff all vazio ou contendo apenas espaços.",
        ));
    }
    validate_nfc(diff_text, "$.diff_text").map_err(|_| {
        FlightAuditError::new(
            AuditErrorCode::BfParseError,
            "Backup Betaflight diff all fora da forma normal Unicode NFC (perfil F0.1).",
        )
    })?;

    let mut features_enabled: BTreeSet<String> = BTreeSet::new();
    let mut features_disabled: BTreeSet<String> = BTreeSet::new();
    let mut serial_ports: BTreeMap<i64, SerialPortConfig> = BTreeMap::new();
    let mut channel_map: Option<String> = None;
    let mut aux_rules: BTreeMap<i64, AuxRule> = BTreeMap::new();
    let mut settings: BTreeMap<String, String> = BTreeMap::new();
    let mut props_off_failsafe_marker = false;

    for (idx, raw_line) in diff_text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(comment_body) = line.strip_prefix('#') {
            if let Some(marker_val) = parse_arkhe_audit_comment(comment_body, line_no)? {
                props_off_failsafe_marker = marker_val;
            }
            continue;
        }

        let tokens: Vec<&str> = line.split_whitespace().collect();
        let directive = tokens[0].to_ascii_lowercase();

        match directive.as_str() {
            "set" => {
                let (key, val) = parse_set_directive(line, line_no)?;
                settings.insert(key, val);
            }
            "feature" => {
                parse_feature_directive(
                    &tokens,
                    line_no,
                    &mut features_enabled,
                    &mut features_disabled,
                )?;
            }
            "serial" => {
                let cfg = parse_serial_directive(&tokens, line_no)?;
                // BF-BYPASS-01: last-write-wins por uart_id.
                serial_ports.insert(cfg.uart_id, cfg);
            }
            "map" => {
                channel_map = Some(parse_map_directive(&tokens, line_no)?);
            }
            "aux" => {
                let rule = parse_aux_directive(&tokens, line_no)?;
                // BF-BYPASS-02: last-write-wins por slot_index.
                aux_rules.insert(rule.slot_index, rule);
            }
            _ => {}
        }
    }

    Ok(ParsedBetaflightDiff {
        features_enabled: features_enabled.into_iter().collect(),
        features_disabled: features_disabled.into_iter().collect(),
        serial_ports: serial_ports.into_values().collect(),
        channel_map,
        aux_rules: aux_rules.into_values().collect(),
        settings,
        props_off_failsafe_marker,
    })
}

fn parse_arkhe_audit_comment(
    comment_body: &str,
    line_no: usize,
) -> Result<Option<bool>, FlightAuditError> {
    let trimmed = comment_body.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("arkhe-audit") {
        return Ok(None);
    }
    let after_prefix = &trimmed["arkhe-audit".len()..];
    let after_colon = after_prefix.trim_start().strip_prefix(':').ok_or_else(|| {
        FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!("Linha {line_no}: marcador `# arkhe-audit:` malformado."),
        )
    })?;
    let (key, val) = after_colon.split_once('=').ok_or_else(|| {
        FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!("Linha {line_no}: marcador `# arkhe-audit:` sem atribuição `=`."),
        )
    })?;
    if !key
        .trim()
        .eq_ignore_ascii_case("props_off_failsafe_verified")
    {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!(
                "Linha {line_no}: chave de marcador `# arkhe-audit:` desconhecida `{}`.",
                key.trim()
            ),
        ));
    }
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(Some(true)),
        "false" | "0" => Ok(Some(false)),
        other => Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!(
                "Linha {line_no}: valor booleano inválido `{other}` em `# arkhe-audit: props_off_failsafe_verified`."
            ),
        )),
    }
}

fn parse_set_directive(line: &str, line_no: usize) -> Result<(String, String), FlightAuditError> {
    // `line` começa com `set` seguido de espaço em branco.
    let rest = line[3..].trim_start();
    let (raw_key, raw_val) = rest.split_once('=').ok_or_else(|| {
        FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!(
                "Linha {line_no}: diretiva `set` malformada (esperado `set <chave> = <valor>`)."
            ),
        )
    })?;
    let key = raw_key.trim();
    let val = raw_val.trim();
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!("Linha {line_no}: nome de parâmetro inválido na diretiva `set`: `{key}`."),
        ));
    }
    if val.is_empty() {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!("Linha {line_no}: valor vazio na diretiva `set {key} =`."),
        ));
    }
    Ok((key.to_ascii_lowercase(), val.to_ascii_uppercase()))
}

fn parse_feature_directive(
    tokens: &[&str],
    line_no: usize,
    enabled: &mut BTreeSet<String>,
    disabled: &mut BTreeSet<String>,
) -> Result<(), FlightAuditError> {
    if tokens.len() != 2 {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!(
                "Linha {line_no}: diretiva `feature` malformada (esperados 2 tokens, recebidos {}).",
                tokens.len()
            ),
        ));
    }
    let raw = tokens[1].trim().to_ascii_uppercase();
    let (is_disable, name) = match raw.strip_prefix('-') {
        Some(stripped) => (true, stripped),
        None => (false, raw.as_str()),
    };
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!("Linha {line_no}: identificador inválido em `feature`: `{raw}`."),
        ));
    }
    if is_disable {
        enabled.remove(name);
        disabled.insert(name.to_string());
    } else {
        disabled.remove(name);
        enabled.insert(name.to_string());
    }
    Ok(())
}

fn parse_non_negative_i64(
    token: &str,
    line_no: usize,
    directive: &str,
    field: &str,
) -> Result<i64, FlightAuditError> {
    let parsed = token.parse::<i64>().map_err(|_| {
        FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!(
                "Linha {line_no}: inteiro inválido para `{field}` na diretiva `{directive}`: `{token}`."
            ),
        )
    })?;
    if parsed < 0 {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!(
                "Linha {line_no}: valor negativo proibido para `{field}` na diretiva `{directive}`: `{parsed}`."
            ),
        ));
    }
    Ok(parsed)
}

fn parse_serial_directive(
    tokens: &[&str],
    line_no: usize,
) -> Result<SerialPortConfig, FlightAuditError> {
    if tokens.len() != 7 {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!(
                "Linha {line_no}: diretiva `serial` malformada (esperados 7 tokens, recebidos {}).",
                tokens.len()
            ),
        ));
    }
    Ok(SerialPortConfig {
        uart_id: parse_non_negative_i64(tokens[1], line_no, "serial", "uart_id")?,
        function_mask: parse_non_negative_i64(tokens[2], line_no, "serial", "function_mask")?,
        msp_baud: parse_non_negative_i64(tokens[3], line_no, "serial", "msp_baud")?,
        gps_baud: parse_non_negative_i64(tokens[4], line_no, "serial", "gps_baud")?,
        telemetry_baud: parse_non_negative_i64(tokens[5], line_no, "serial", "telemetry_baud")?,
        blackbox_baud: parse_non_negative_i64(tokens[6], line_no, "serial", "blackbox_baud")?,
    })
}

fn parse_map_directive(tokens: &[&str], line_no: usize) -> Result<String, FlightAuditError> {
    if tokens.len() != 2 {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!(
                "Linha {line_no}: diretiva `map` malformada (esperados 2 tokens, recebidos {}).",
                tokens.len()
            ),
        ));
    }
    let map_val = tokens[1].trim().to_ascii_uppercase();
    if map_val.is_empty() || !map_val.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!("Linha {line_no}: ordem de canais inválida em `map`: `{map_val}`."),
        ));
    }
    Ok(map_val)
}

fn parse_aux_directive(tokens: &[&str], line_no: usize) -> Result<AuxRule, FlightAuditError> {
    if tokens.len() != 6 && tokens.len() != 8 {
        return Err(FlightAuditError::new(
            AuditErrorCode::BfParseError,
            format!(
                "Linha {line_no}: diretiva `aux` malformada (esperados 6 ou 8 tokens, recebidos {}).",
                tokens.len()
            ),
        ));
    }
    let slot_index = parse_non_negative_i64(tokens[1], line_no, "aux", "slot_index")?;
    let mode_id = parse_non_negative_i64(tokens[2], line_no, "aux", "mode_id")?;
    let aux_channel = parse_non_negative_i64(tokens[3], line_no, "aux", "aux_channel")?;
    let range_start = parse_non_negative_i64(tokens[4], line_no, "aux", "range_start")?;
    let range_end = parse_non_negative_i64(tokens[5], line_no, "aux", "range_end")?;
    let mut dir = 0;
    if tokens.len() == 8 {
        let parsed_dir = parse_non_negative_i64(tokens[6], line_no, "aux", "dir")?;
        if parsed_dir != 0 && parsed_dir != 1 {
            return Err(FlightAuditError::new(
                AuditErrorCode::BfParseError,
                format!(
                    "Linha {line_no}: valor inválido para `dir` na diretiva `aux`: `{parsed_dir}` (esperado 0 ou 1)."
                ),
            ));
        }
        let _logic = parse_non_negative_i64(tokens[7], line_no, "aux", "logic")?;
        dir = parsed_dir;
    }
    Ok(AuxRule {
        slot_index,
        mode_id,
        aux_channel,
        range_start,
        range_end,
        dir,
    })
}

/// Faz o parsing estrito F0.1 de um perfil JSON `EdgeTX`/`ExpressLRS`.
///
/// Fecha `ELRS-BYPASS-04`:
/// - Rejeita chaves JSON duplicadas em qualquer profundidade (`AuditErrorCode::ElrsDuplicateKey`);
/// - Rejeita colisões *case-insensitive* ou de espaços em chaves normalizadas (`AuditErrorCode::ElrsDuplicateKey`);
/// - Rejeita BOM UTF-8, entrada vazia, floats, inteiros fora de `±(2^53 - 1)`, strings fora de NFC
///   e campos desconhecidos (`AuditErrorCode::ElrsStrictParseError`);
/// - Detecta chaves de segredo em texto claro (`binding_phrase` etc.) definindo
///   `plaintext_secret_detected = true` sem jamais copiar, armazenar ou exibir o valor.
pub fn parse_elrs_profile_strict_json(raw: &str) -> Result<ElrsProfileInput, FlightAuditError> {
    let value = parse_strict_json_value(raw).map_err(map_usf_error_for_elrs)?;
    let map = value.as_object().ok_or_else(|| {
        FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            "O perfil EdgeTX/ExpressLRS deve ser um objeto JSON.",
        )
    })?;

    let mut seen_normalized: BTreeSet<String> = BTreeSet::new();
    let mut profile = ElrsProfileInput::default();

    for (raw_key, val) in map {
        let norm_key = raw_key.trim().to_ascii_lowercase();
        if !seen_normalized.insert(norm_key.clone()) {
            return Err(FlightAuditError::new(
                AuditErrorCode::ElrsDuplicateKey,
                format!(
                    "Colisão case-insensitive ou de espaços de chave JSON no perfil ELRS: `{norm_key}`."
                ),
            ));
        }

        if PLAINTEXT_SECRET_KEYS.contains(&norm_key.as_str()) {
            profile.plaintext_secret_detected = true;
            // Nunca copiar, inspecionar ou formatar o valor do segredo em texto claro.
            continue;
        }

        match norm_key.as_str() {
            "internal_rf" => {
                profile.internal_rf = extract_optional_upper_string(val, "internal_rf")?;
            }
            "channel_order" => {
                profile.channel_order = extract_optional_upper_string(val, "channel_order")?;
            }
            "tx_version" => {
                profile.tx_version = extract_optional_trimmed_string(val, "tx_version")?;
            }
            "rx_version" => {
                profile.rx_version = extract_optional_trimmed_string(val, "rx_version")?;
            }
            "binding_phrase_sha256" => {
                profile.binding_phrase_sha256 =
                    extract_optional_trimmed_string(val, "binding_phrase_sha256")?;
            }
            "binding_phrase_configured" => {
                profile.binding_phrase_configured =
                    extract_optional_bool(val, "binding_phrase_configured")?.unwrap_or(false);
            }
            "packet_rate_hz" => {
                profile.packet_rate_hz = extract_optional_i64(val, "packet_rate_hz")?;
            }
            "aux1_in_all_packets" => {
                profile.aux1_in_all_packets = extract_optional_bool(val, "aux1_in_all_packets")?;
            }
            "plaintext_secret_detected" => {
                if extract_optional_bool(val, "plaintext_secret_detected")?.unwrap_or(false) {
                    profile.plaintext_secret_detected = true;
                }
            }
            _ => {
                return Err(FlightAuditError::new(
                    AuditErrorCode::ElrsStrictParseError,
                    format!("Campo desconhecido no perfil ELRS sob perfil F0.1: `{norm_key}`."),
                ));
            }
        }
    }

    Ok(profile)
}

fn map_usf_error_for_elrs(err: UsfContractError) -> FlightAuditError {
    match err {
        UsfContractError::DuplicateJsonKey { path, key } => FlightAuditError::new(
            AuditErrorCode::ElrsDuplicateKey,
            format!("Chave JSON duplicada detectada no perfil ELRS em `{path}`: `{key}`."),
        ),
        UsfContractError::Utf8BomForbidden => FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            "BOM UTF-8 proibido no perfil JSON ELRS sob perfil F0.1.",
        ),
        UsfContractError::EmptyInput => FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            "Perfil JSON ELRS vazio.",
        ),
        UsfContractError::NonNfcString { path } => FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            format!("String fora da forma normal Unicode NFC em `{path}`."),
        ),
        UsfContractError::ForbiddenFloat { path } => FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            format!("Número em ponto flutuante proibido sob perfil F0.1 em `{path}`."),
        ),
        UsfContractError::UnsafeInteger { path, .. } => FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            format!("Inteiro fora do intervalo seguro JSON em `{path}`."),
        ),
        other => FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            format!("Erro de sintaxe JSON estrito F0.1 no perfil ELRS: {other}"),
        ),
    }
}

fn extract_optional_trimmed_string(
    val: &Value,
    field: &str,
) -> Result<Option<String>, FlightAuditError> {
    match val {
        Value::Null => Ok(None),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        _ => Err(FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            format!("Tipo inválido para `{field}`: esperada string ou null."),
        )),
    }
}

fn extract_optional_upper_string(
    val: &Value,
    field: &str,
) -> Result<Option<String>, FlightAuditError> {
    Ok(extract_optional_trimmed_string(val, field)?.map(|s| s.to_ascii_uppercase()))
}

fn extract_optional_bool(val: &Value, field: &str) -> Result<Option<bool>, FlightAuditError> {
    match val {
        Value::Null => Ok(None),
        Value::Bool(b) => Ok(Some(*b)),
        _ => Err(FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            format!("Tipo inválido para `{field}`: esperado booleano ou null."),
        )),
    }
}

fn extract_optional_i64(val: &Value, field: &str) -> Result<Option<i64>, FlightAuditError> {
    match val {
        Value::Null => Ok(None),
        Value::Number(n) => n.as_i64().map(Some).ok_or_else(|| {
            FlightAuditError::new(
                AuditErrorCode::ElrsStrictParseError,
                format!("Tipo inválido para `{field}`: esperado inteiro seguro ou null."),
            )
        }),
        _ => Err(FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            format!("Tipo inválido para `{field}`: esperado inteiro seguro ou null."),
        )),
    }
}

/// Faz o parsing estrito F0.1 de um arquivo JSON contendo [`BetaflightDiffPolicy`].
pub fn parse_bf_policy_strict_json(raw: &str) -> Result<BetaflightDiffPolicy, FlightAuditError> {
    from_strict_json::<BetaflightDiffPolicy>(raw).map_err(|err| {
        FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            format!("Política Betaflight inválida sob perfil F0.1: {err}"),
        )
    })
}

/// Faz o parsing estrito F0.1 de um arquivo JSON contendo [`ElrsRadioPolicy`].
pub fn parse_elrs_policy_strict_json(raw: &str) -> Result<ElrsRadioPolicy, FlightAuditError> {
    from_strict_json::<ElrsRadioPolicy>(raw).map_err(|err| {
        FlightAuditError::new(
            AuditErrorCode::ElrsStrictParseError,
            format!("Política ELRS inválida sob perfil F0.1: {err}"),
        )
    })
}

/// Extrai a versão *major* de uma string semver (`v?MAJOR.MINOR(.PATCH)?([-+...])?`).
fn extract_major_version(version: Option<&str>) -> Option<u64> {
    let trimmed = version?.trim();
    let rest = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let main_part = rest.split(['-', '+']).next()?;
    let mut parts = main_part.split('.');
    let major_str = parts.next()?;
    let minor_str = parts.next()?;
    let patch_opt = parts.next();
    if parts.next().is_some() {
        return None;
    }
    if major_str.is_empty()
        || !major_str.bytes().all(|b| b.is_ascii_digit())
        || minor_str.is_empty()
        || !minor_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    if let Some(patch_str) = patch_opt {
        if patch_str.is_empty() || !patch_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    major_str.parse::<u64>().ok()
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Executa a auditoria determinística completa (Etapa 5 Betaflight + Etapa 6 ELRS + checagem cruzada).
pub fn audit_flight_config(
    bf_input: &BetaflightAuditInput,
    elrs_profile: &ElrsProfileInput,
    elrs_policy: &ElrsRadioPolicy,
) -> Result<FlightConfigAuditResult, FlightAuditError> {
    let parsed_diff = parse_betaflight_diff_strict(&bf_input.diff_text)?;
    let (bf_findings, bf_summary) = audit_betaflight(
        &parsed_diff,
        &bf_input.policy,
        bf_input.props_off_failsafe_verified,
    );
    let (elrs_findings, elrs_summary) = audit_elrs(elrs_profile, elrs_policy);

    let mut findings = Vec::with_capacity(bf_findings.len() + elrs_findings.len() + 1);
    findings.extend(bf_findings);
    findings.extend(elrs_findings);

    if let (Some(bf_map), Some(elrs_order)) = (
        parsed_diff.channel_map.as_deref(),
        elrs_profile.channel_order.as_deref(),
    ) {
        if !bf_map.starts_with(elrs_order) {
            findings.push(AuditFinding {
                rule_id: "CROSS_CHANNEL_MAP_CONSISTENCY".to_string(),
                scope: "cross_check".to_string(),
                severity: AuditSeverity::Error,
                message: "Divergência entre o mapeamento de canais do Betaflight e a ordem de canais configurada no EdgeTX.".to_string(),
                expected: format!("Betaflight map iniciando com {elrs_order}"),
                observed: format!("Betaflight={bf_map}, EdgeTX={elrs_order}"),
            });
        }
    }

    let error_count = findings
        .iter()
        .filter(|f| f.severity == AuditSeverity::Error)
        .count();
    let warning_count = findings
        .iter()
        .filter(|f| f.severity == AuditSeverity::Warning)
        .count();
    let failed_rule_ids: Vec<String> = findings
        .iter()
        .filter(|f| f.severity == AuditSeverity::Error)
        .map(|f| f.rule_id.clone())
        .collect();

    Ok(FlightConfigAuditResult {
        passed: error_count == 0,
        error_count,
        warning_count,
        failed_rule_ids,
        findings,
        betaflight_summary: bf_summary,
        elrs_summary,
    })
}

fn audit_betaflight(
    parsed: &ParsedBetaflightDiff,
    policy: &BetaflightDiffPolicy,
    props_off_failsafe_verified: Option<bool>,
) -> (Vec<AuditFinding>, BetaflightSummary) {
    let mut findings: Vec<AuditFinding> = Vec::new();

    let rx_serial_enabled = parsed.features_enabled.iter().any(|f| f == "RX_SERIAL");
    if policy.require_rx_serial_feature && !rx_serial_enabled {
        let observed = if parsed.features_disabled.iter().any(|f| f == "RX_SERIAL") {
            "disabled (-RX_SERIAL)".to_string()
        } else {
            "absent".to_string()
        };
        findings.push(AuditFinding {
            rule_id: "BF_FEATURE_RX_SERIAL".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message: "A feature RX_SERIAL precisa estar habilitada no Betaflight diff all."
                .to_string(),
            expected: "feature RX_SERIAL".to_string(),
            observed,
        });
    }

    let serial_rx_uarts: Vec<i64> = parsed
        .serial_ports
        .iter()
        .filter(|p| p.has_serial_rx())
        .map(|p| p.uart_id)
        .collect();
    if policy.require_serial_rx_uart && serial_rx_uarts.is_empty() {
        findings.push(AuditFinding {
            rule_id: "BF_SERIAL_RX_UART".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message:
                "Nenhuma UART configurada com Serial RX (bitmask 64) em 'serial <uart> 64 ...'."
                    .to_string(),
            expected: "serial <uart> 64 ...".to_string(),
            observed: "nenhuma UART com bitmask 64".to_string(),
        });
    }

    let serialrx_provider = parsed.settings.get("serialrx_provider").cloned();
    let expected_provider = policy
        .expected_serialrx_provider
        .trim()
        .to_ascii_uppercase();
    if serialrx_provider.as_deref() != Some(expected_provider.as_str()) {
        findings.push(AuditFinding {
            rule_id: "BF_SERIALRX_PROVIDER".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message: format!(
                "Protocolo serialrx_provider incompatível: esperado {expected_provider}."
            ),
            expected: expected_provider,
            observed: serialrx_provider
                .clone()
                .unwrap_or_else(|| "absent".to_string()),
        });
    }

    let motor_pwm_protocol = parsed.settings.get("motor_pwm_protocol").cloned();
    let expected_motor_proto = policy
        .expected_motor_pwm_protocol
        .trim()
        .to_ascii_uppercase();
    if motor_pwm_protocol.as_deref() != Some(expected_motor_proto.as_str()) {
        findings.push(AuditFinding {
            rule_id: "BF_MOTOR_PWM_PROTOCOL".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message: format!(
                "Protocolo de ESC motor_pwm_protocol incompatível: esperado {expected_motor_proto}."
            ),
            expected: expected_motor_proto,
            observed: motor_pwm_protocol
                .clone()
                .unwrap_or_else(|| "absent".to_string()),
        });
    }

    let dshot_bidir = parsed.settings.get("dshot_bidir").cloned();
    if policy.require_dshot_bidir
        && policy.dshot_bidir_supported
        && dshot_bidir.as_deref() != Some("ON")
    {
        findings.push(AuditFinding {
            rule_id: "BF_DSHOT_BIDIR".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message: "dshot_bidir deve estar ON quando o ESC suporta DShot bidirecional."
                .to_string(),
            expected: "ON".to_string(),
            observed: dshot_bidir.clone().unwrap_or_else(|| "absent".to_string()),
        });
    }

    let expected_map = policy.expected_channel_map.trim().to_ascii_uppercase();
    if parsed.channel_map.as_deref() != Some(expected_map.as_str()) {
        findings.push(AuditFinding {
            rule_id: "BF_CHANNEL_MAP".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message: format!("Mapeamento de canais incompatível: esperado 'map {expected_map}'."),
            expected: expected_map,
            observed: parsed
                .channel_map
                .clone()
                .unwrap_or_else(|| "absent".to_string()),
        });
    }

    let active_arm_rules: Vec<&AuxRule> = parsed
        .aux_rules
        .iter()
        .filter(|rule| rule.mode_id == BETAFLIGHT_MODE_ARM_ID && rule.is_active())
        .collect();
    let has_arm_on_aux1_channel = active_arm_rules
        .iter()
        .any(|rule| rule.aux_channel == BETAFLIGHT_AUX1_CHANNEL_INDEX);
    if policy.require_arm_on_aux1 && !has_arm_on_aux1_channel {
        findings.push(AuditFinding {
            rule_id: "BF_AUX_ARM_AUX1".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message: "Modo ARM (mode_id=0) não encontrado com faixa ativa em AUX1 (aux_channel=0)."
                .to_string(),
            expected: "aux <slot> 0 0 <start> <end> 0 0 (1 slot único com margem desarmada)"
                .to_string(),
            observed: "absent_or_invalid".to_string(),
        });
    }
    if active_arm_rules.len() > 1 {
        let slots_desc: Vec<String> = active_arm_rules
            .iter()
            .map(|r| {
                format!(
                    "slot={} aux=AUX{} ({}..{})",
                    r.slot_index,
                    r.aux_channel + 1,
                    r.range_start,
                    r.range_end
                )
            })
            .collect();
        findings.push(AuditFinding {
            rule_id: "BF_AUX_ARM_MULTIPLE_SLOTS".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message: "Múltiplos slots aux ativos configurados para o modo ARM (mode_id=0); exigido exatamente 1 slot em AUX1.".to_string(),
            expected: "exatamente 1 slot ativo de ARM em AUX1".to_string(),
            observed: slots_desc.join(", "),
        });
    }
    for rule in &active_arm_rules {
        if rule.dir != 0 {
            findings.push(AuditFinding {
                rule_id: "BF_AUX_ARM_INVERTED_LOGIC".to_string(),
                scope: "betaflight".to_string(),
                severity: AuditSeverity::Error,
                message: "Modo ARM configurado com lógica invertida (dir != 0); exigida lógica normal não invertida (dir=0).".to_string(),
                expected: "dir=0".to_string(),
                observed: format!("slot={} dir={}", rule.slot_index, rule.dir),
            });
        }
        if !rule.has_disarmed_margin() {
            findings.push(AuditFinding {
                rule_id: "BF_AUX_ARM_ALWAYS_ARMED".to_string(),
                scope: "betaflight".to_string(),
                severity: AuditSeverity::Error,
                message: "Faixa PWM do modo ARM não preserva margem desarmada obrigatória (cobre ambos os extremos 1000..2000 µs ou não satisfaz start >= 1300 || end <= 1700).".to_string(),
                expected: "faixa com margem desarmada (start >= 1300 ou end <= 1700, sem cobrir 1000..2000 µs)".to_string(),
                observed: format!(
                    "slot={} {}..{}",
                    rule.slot_index, rule.range_start, rule.range_end
                ),
            });
        }
    }
    let has_arm_aux1 = active_arm_rules.len() == 1
        && active_arm_rules[0].aux_channel == BETAFLIGHT_AUX1_CHANNEL_INDEX
        && active_arm_rules[0].dir == 0
        && active_arm_rules[0].has_disarmed_margin();

    let has_angle_mode = parsed
        .aux_rules
        .iter()
        .any(|rule| rule.mode_id == BETAFLIGHT_MODE_ANGLE_ID && rule.is_active());
    if policy.require_angle_mode && !has_angle_mode {
        findings.push(AuditFinding {
            rule_id: "BF_AUX_ANGLE_MODE".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message: "Modo ANGLE (mode_id=1) não encontrado com faixa ativa na configuração aux."
                .to_string(),
            expected: "aux <slot> 1 <aux_channel> <start> <end> (900 <= start < end <= 2100)"
                .to_string(),
            observed: "absent_or_invalid".to_string(),
        });
    }

    let failsafe_procedure = parsed.settings.get("failsafe_procedure").cloned();
    let expected_failsafe = policy
        .expected_failsafe_procedure
        .trim()
        .to_ascii_uppercase();
    if failsafe_procedure.as_deref() != Some(expected_failsafe.as_str()) {
        findings.push(AuditFinding {
            rule_id: "BF_FAILSAFE_PROCEDURE".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message: format!(
                "Procedimento de failsafe inseguro ou ausente: esperado {expected_failsafe}."
            ),
            expected: expected_failsafe,
            observed: failsafe_procedure
                .clone()
                .unwrap_or_else(|| "absent".to_string()),
        });
    }

    let effective_props_off =
        props_off_failsafe_verified.unwrap_or(parsed.props_off_failsafe_marker);
    if policy.require_props_off_failsafe_test && !effective_props_off {
        findings.push(AuditFinding {
            rule_id: "BF_PROPS_OFF_FAILSAFE_TEST".to_string(),
            scope: "betaflight".to_string(),
            severity: AuditSeverity::Error,
            message:
                "Ausência de confirmação explícita do teste de failsafe em bancada sem hélices."
                    .to_string(),
            expected: "props_off_failsafe_verified=true".to_string(),
            observed: "false".to_string(),
        });
    }

    audit_vbat_cell_limits(&parsed.settings, &mut findings);

    let summary = BetaflightSummary {
        rx_serial_enabled,
        serial_rx_uarts,
        serialrx_provider,
        motor_pwm_protocol,
        dshot_bidir,
        channel_map: parsed.channel_map.clone(),
        arm_on_aux1: has_arm_aux1,
        angle_mode_configured: has_angle_mode,
        failsafe_procedure,
        props_off_failsafe_verified: effective_props_off,
    };
    (findings, summary)
}

fn audit_vbat_cell_limits(settings: &BTreeMap<String, String>, findings: &mut Vec<AuditFinding>) {
    let min_cell_cv = match settings.get("vbat_min_cell_voltage") {
        Some(raw) => match raw.parse::<i64>() {
            Ok(val)
                if (BETAFLIGHT_VBAT_MIN_CELL_CENTIVOLTS
                    ..=BETAFLIGHT_VBAT_MIN_CELL_MAX_CENTIVOLTS)
                    .contains(&val) =>
            {
                Some(val)
            }
            Ok(val) => {
                findings.push(AuditFinding {
                    rule_id: "BF_VBAT_CELL_LIMITS".to_string(),
                    scope: "betaflight".to_string(),
                    severity: AuditSeverity::Error,
                    message: format!(
                        "Tensão mínima por célula LiPo insegura em `vbat_min_cell_voltage`: {val} (fora de {BETAFLIGHT_VBAT_MIN_CELL_CENTIVOLTS}..={BETAFLIGHT_VBAT_MIN_CELL_MAX_CENTIVOLTS}, equivalente a 3.0–3.8 V)."
                    ),
                    expected: format!(
                        "vbat_min_cell_voltage em {BETAFLIGHT_VBAT_MIN_CELL_CENTIVOLTS}..={BETAFLIGHT_VBAT_MIN_CELL_MAX_CENTIVOLTS} (3.0–3.8 V)"
                    ),
                    observed: format!("vbat_min_cell_voltage={val}"),
                });
                Some(val)
            }
            Err(_) => {
                findings.push(AuditFinding {
                    rule_id: "BF_VBAT_CELL_LIMITS".to_string(),
                    scope: "betaflight".to_string(),
                    severity: AuditSeverity::Error,
                    message: format!(
                        "Valor inválido para `vbat_min_cell_voltage`: `{raw}` (esperado inteiro em centivolts em {BETAFLIGHT_VBAT_MIN_CELL_CENTIVOLTS}..={BETAFLIGHT_VBAT_MIN_CELL_MAX_CENTIVOLTS})."
                    ),
                    expected: format!(
                        "inteiro em {BETAFLIGHT_VBAT_MIN_CELL_CENTIVOLTS}..={BETAFLIGHT_VBAT_MIN_CELL_MAX_CENTIVOLTS} (3.0–3.8 V)"
                    ),
                    observed: format!("vbat_min_cell_voltage={raw}"),
                });
                None
            }
        },
        None => None,
    };

    let warning_cell_cv = match settings.get("vbat_warning_cell_voltage") {
        Some(raw) => match raw.parse::<i64>() {
            Ok(val)
                if (BETAFLIGHT_VBAT_WARNING_CELL_CENTIVOLTS
                    ..=BETAFLIGHT_VBAT_WARNING_CELL_MAX_CENTIVOLTS)
                    .contains(&val) =>
            {
                Some(val)
            }
            Ok(val) => {
                findings.push(AuditFinding {
                    rule_id: "BF_VBAT_CELL_LIMITS".to_string(),
                    scope: "betaflight".to_string(),
                    severity: AuditSeverity::Error,
                    message: format!(
                        "Tensão de alerta por célula LiPo insegura em `vbat_warning_cell_voltage`: {val} (fora de {BETAFLIGHT_VBAT_WARNING_CELL_CENTIVOLTS}..={BETAFLIGHT_VBAT_WARNING_CELL_MAX_CENTIVOLTS}, equivalente a 3.3–3.9 V)."
                    ),
                    expected: format!(
                        "vbat_warning_cell_voltage em {BETAFLIGHT_VBAT_WARNING_CELL_CENTIVOLTS}..={BETAFLIGHT_VBAT_WARNING_CELL_MAX_CENTIVOLTS} (3.3–3.9 V)"
                    ),
                    observed: format!("vbat_warning_cell_voltage={val}"),
                });
                Some(val)
            }
            Err(_) => {
                findings.push(AuditFinding {
                    rule_id: "BF_VBAT_CELL_LIMITS".to_string(),
                    scope: "betaflight".to_string(),
                    severity: AuditSeverity::Error,
                    message: format!(
                        "Valor inválido para `vbat_warning_cell_voltage`: `{raw}` (esperado inteiro em centivolts em {BETAFLIGHT_VBAT_WARNING_CELL_CENTIVOLTS}..={BETAFLIGHT_VBAT_WARNING_CELL_MAX_CENTIVOLTS})."
                    ),
                    expected: format!(
                        "inteiro em {BETAFLIGHT_VBAT_WARNING_CELL_CENTIVOLTS}..={BETAFLIGHT_VBAT_WARNING_CELL_MAX_CENTIVOLTS} (3.3–3.9 V)"
                    ),
                    observed: format!("vbat_warning_cell_voltage={raw}"),
                });
                None
            }
        },
        None => None,
    };

    if let (Some(min_cv), Some(warn_cv)) = (min_cell_cv, warning_cell_cv) {
        if warn_cv < min_cv {
            findings.push(AuditFinding {
                rule_id: "BF_VBAT_CELL_LIMITS".to_string(),
                scope: "betaflight".to_string(),
                severity: AuditSeverity::Error,
                message: format!(
                    "Incoerência nos limites LiPo: `vbat_warning_cell_voltage` ({warn_cv}) é inferior a `vbat_min_cell_voltage` ({min_cv})."
                ),
                expected: "vbat_warning_cell_voltage >= vbat_min_cell_voltage".to_string(),
                observed: format!(
                    "vbat_warning_cell_voltage={warn_cv} < vbat_min_cell_voltage={min_cv}"
                ),
            });
        }
    }
}

fn audit_elrs(
    profile: &ElrsProfileInput,
    policy: &ElrsRadioPolicy,
) -> (Vec<AuditFinding>, ElrsSummary) {
    let mut findings: Vec<AuditFinding> = Vec::new();

    let expected_rf = policy.expected_internal_rf.trim().to_ascii_uppercase();
    if profile.internal_rf.as_deref() != Some(expected_rf.as_str()) {
        findings.push(AuditFinding {
            rule_id: "ELRS_INTERNAL_RF".to_string(),
            scope: "elrs".to_string(),
            severity: AuditSeverity::Error,
            message: format!("EdgeTX Internal RF incompatível: esperado {expected_rf}."),
            expected: expected_rf,
            observed: profile
                .internal_rf
                .clone()
                .unwrap_or_else(|| "absent".to_string()),
        });
    }

    let expected_order = policy.expected_channel_order.trim().to_ascii_uppercase();
    if profile.channel_order.as_deref() != Some(expected_order.as_str()) {
        findings.push(AuditFinding {
            rule_id: "ELRS_CHANNEL_ORDER".to_string(),
            scope: "elrs".to_string(),
            severity: AuditSeverity::Error,
            message: format!("Ordem de canais EdgeTX incompatível: esperada {expected_order}."),
            expected: expected_order,
            observed: profile
                .channel_order
                .clone()
                .unwrap_or_else(|| "absent".to_string()),
        });
    }

    let min_major = u64::from(policy.min_major_version);
    let tx_major = extract_major_version(profile.tx_version.as_deref());
    let rx_major = extract_major_version(profile.rx_version.as_deref());
    let major_match =
        matches!((tx_major, rx_major), (Some(tx), Some(rx)) if tx == rx && tx >= min_major);
    if policy.require_matching_major_version && !major_match {
        findings.push(AuditFinding {
            rule_id: "ELRS_MAJOR_VERSION_MATCH".to_string(),
            scope: "elrs".to_string(),
            severity: AuditSeverity::Error,
            message: format!(
                "Versão major do ExpressLRS incompatível, malformada ou abaixo do piso >= {}.x entre TX e RX (exige mesma família major >= {}.x).",
                policy.min_major_version, policy.min_major_version
            ),
            expected: format!(
                "tx_major == rx_major >= {} (semver válido)",
                policy.min_major_version
            ),
            observed: format!(
                "tx={}, rx={}",
                profile.tx_version.as_deref().unwrap_or("absent"),
                profile.rx_version.as_deref().unwrap_or("absent")
            ),
        });
    }

    if profile.plaintext_secret_detected {
        findings.push(AuditFinding {
            rule_id: "ELRS_BINDING_PHRASE_NO_PLAINTEXT".to_string(),
            scope: "elrs".to_string(),
            severity: AuditSeverity::Error,
            message: "Detectado segredo de binding phrase em texto claro na entrada; forneça apenas hash SHA-256 ou indicador booleano de presença.".to_string(),
            expected: "apenas binding_phrase_sha256 ou binding_phrase_configured".to_string(),
            observed: "plaintext_key_detected (redacted)".to_string(),
        });
    }

    let hash_present = profile.binding_phrase_sha256.is_some();
    let hash_valid = profile
        .binding_phrase_sha256
        .as_deref()
        .is_some_and(is_valid_sha256_hex);
    if hash_present && !hash_valid {
        findings.push(AuditFinding {
            rule_id: "ELRS_BINDING_PHRASE".to_string(),
            scope: "elrs".to_string(),
            severity: AuditSeverity::Error,
            message: "Hash SHA-256 da binding phrase inválido (esperados 64 dígitos hexadecimais)."
                .to_string(),
            expected: "sha256 hex de 64 caracteres".to_string(),
            observed: "invalid_sha256_format".to_string(),
        });
    } else if policy.require_binding_phrase && !(hash_valid || profile.binding_phrase_configured) {
        findings.push(AuditFinding {
            rule_id: "ELRS_BINDING_PHRASE".to_string(),
            scope: "elrs".to_string(),
            severity: AuditSeverity::Error,
            message: "Binding phrase não configurada (ausência de hash SHA-256 válido ou confirmação booleana de presença).".to_string(),
            expected: "binding_phrase_sha256 válido ou binding_phrase_configured=true".to_string(),
            observed: "absent".to_string(),
        });
    }

    let rate_valid = profile
        .packet_rate_hz
        .is_some_and(|r| r >= policy.min_packet_rate_hz && r <= policy.max_packet_rate_hz);
    if !rate_valid {
        findings.push(AuditFinding {
            rule_id: "ELRS_PACKET_RATE_HZ".to_string(),
            scope: "elrs".to_string(),
            severity: AuditSeverity::Error,
            message: format!(
                "Taxa de pacotes ExpressLRS fora da faixa permitida ({}-{} Hz).",
                policy.min_packet_rate_hz, policy.max_packet_rate_hz
            ),
            expected: format!(
                "{}..{} Hz",
                policy.min_packet_rate_hz, policy.max_packet_rate_hz
            ),
            observed: profile
                .packet_rate_hz
                .map_or_else(|| "absent".to_string(), |r| r.to_string()),
        });
    }

    if policy.require_aux1_all_packets && profile.aux1_in_all_packets != Some(true) {
        findings.push(AuditFinding {
            rule_id: "ELRS_AUX1_ALL_PACKETS".to_string(),
            scope: "elrs".to_string(),
            severity: AuditSeverity::Error,
            message:
                "Canal AUX1 (ARM) deve ser transmitido em todos os pacotes do enlace ExpressLRS."
                    .to_string(),
            expected: "aux1_in_all_packets=true".to_string(),
            observed: profile
                .aux1_in_all_packets
                .map_or_else(|| "absent".to_string(), |b| b.to_string()),
        });
    }

    let summary = ElrsSummary {
        internal_rf: profile.internal_rf.clone(),
        channel_order: profile.channel_order.clone(),
        tx_version: profile.tx_version.clone(),
        rx_version: profile.rx_version.clone(),
        major_version_match: major_match,
        binding_phrase_configured: hash_valid || profile.binding_phrase_configured,
        binding_phrase_hash_valid: hash_valid,
        plaintext_secret_detected: profile.plaintext_secret_detected,
        packet_rate_hz: profile.packet_rate_hz,
        aux1_in_all_packets: profile.aux1_in_all_packets,
    };
    (findings, summary)
}
