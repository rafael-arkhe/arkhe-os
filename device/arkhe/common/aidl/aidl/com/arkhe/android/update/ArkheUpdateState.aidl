package com.arkhe.android.update;

/**
 * Maquina de 18 estados fail-closed (IDLE..QUARANTINED) para observacao userspace
 * de atualizacoes no Android 17 QPR2.
 * Nota normativa: PAYLOAD_APPLICATION_COMPLETE e tratado estritamente como evento interno
 * em ArkheUpdateEventType e nunca como estado publico neste enum.
 */
@Backing(type="int")
enum ArkheUpdateState {
    IDLE = 0,
    CHECKING_FOR_UPDATE = 1,
    UPDATE_AVAILABLE = 2,
    DOWNLOADING = 3,
    VERIFYING = 4,
    FINALIZING = 5,
    UPDATED_NEED_REBOOT = 6,
    REPORTING_ERROR_EVENT = 7,
    ATTEMPTING_ROLLBACK = 8,
    DISABLED = 9,
    NEED_PERMISSION_TO_UPDATE = 10,
    CLEANUP_PREVIOUS_UPDATE = 11,
    BOOT_EVIDENCE_PENDING = 12,
    BOOT_VERIFIED = 13,
    PERSISTENCE_FAILED = 14,
    DEGRADED_OBSERVATION = 15,
    FAIL_CLOSED_HALT = 16,
    QUARANTINED = 17,
}
