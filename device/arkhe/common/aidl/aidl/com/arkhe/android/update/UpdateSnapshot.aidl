package com.arkhe.android.update;

import com.arkhe.android.update.ArkheError;
import com.arkhe.android.update.ArkheServiceHealth;
import com.arkhe.android.update.ArkheUpdateState;

/**
 * Fotografia somente-leitura do estado atual de observacao de atualizacoes
 * e do resumo de evidencia de boot (BootEvidence).
 */
parcelable UpdateSnapshot {
    long snapshotId = 0;
    long capturedAtMonotonicNs = 0;
    long lastPersistedSequence = 0;
    ArkheUpdateState currentState = ArkheUpdateState.IDLE;
    ArkheServiceHealth serviceHealth = ArkheServiceHealth.HEALTH_UNKNOWN;
    int rawUpdateEngineStatus = -1;
    int rawUpdateEngineErrorCode = -1;
    float progressPercent = 0.0f;
    ArkheError lastError = ArkheError.NONE;
    String bootEvidenceState = "BOOT_EVIDENCE_UNAVAILABLE";
    String activeSlotReadOnly = "";
    boolean keyMintAttested = false;
}
