package com.arkhe.android.update;

/**
 * Classificacao canonica de eventos internos observados no fluxo
 * RECEIVE_EVENT -> COMMIT -> ACKNOWLEDGE.
 * PAYLOAD_APPLICATION_COMPLETE permanece estritamente como evento interno.
 */
@Backing(type="int")
enum ArkheUpdateEventType {
    UNKNOWN = 0,
    STATUS_UPDATE = 1,
    PAYLOAD_APPLICATION_COMPLETE = 2,
    ERROR_REPORTED = 3,
    PERSISTENCE_COMMITTED = 4,
    PERSISTENCE_FAILED = 5,
    BOOT_EVIDENCE_UPDATED = 6,
    HEALTH_CHANGED = 7,
    QUARANTINE_ENTERED = 8,
}
