package com.arkhe.android.update;

/**
 * Codigos de erro fail-closed do contrato de observacao de atualizacoes Arkhe-OS (Fase 1).
 * Contrato apenas estrutural (SERVICE_IMPLEMENTATION_NOT_AUTHORIZED, FREEZE_NOT_AUTHORIZED).
 */
@Backing(type="int")
enum ArkheError {
    NONE = 0,
    INVALID_ARGUMENT = 1,
    INVALID_STATE_TRANSITION = 2,
    PERSISTENCE_COMMIT_FAILED = 3,
    BOOT_EVIDENCE_UNAVAILABLE = 4,
    BOOT_EVIDENCE_INVALID = 5,
    OBSERVATION_DEGRADED = 6,
    CALLBACK_REGISTRATION_LIMIT = 7,
    UNAUTHORIZED_CALLER = 8,
    INTERNAL_FAIL_CLOSED = 9,
    QUARANTINED = 10,
}
