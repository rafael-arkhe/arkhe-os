package com.arkhe.android.update;

import com.arkhe.android.update.ArkheError;
import com.arkhe.android.update.ArkheUpdateEventType;
import com.arkhe.android.update.ArkheUpdateState;

/**
 * Evento normalizado e auditavel de observacao de atualizacao.
 * Preserva integralmente rawUpdateEngineStatus e rawUpdateEngineErrorCode
 * e registra se o commit transacional ocorreu antes do ACK.
 */
parcelable UpdateEvent {
    long eventId = 0;
    long sequenceNumber = 0;
    long observedAtMonotonicNs = 0;
    ArkheUpdateEventType eventType = ArkheUpdateEventType.UNKNOWN;
    ArkheUpdateState previousState = ArkheUpdateState.IDLE;
    ArkheUpdateState currentState = ArkheUpdateState.IDLE;
    int rawUpdateEngineStatus = -1;
    int rawUpdateEngineErrorCode = -1;
    float progressPercent = 0.0f;
    ArkheError arkheError = ArkheError.NONE;
    boolean persistedBeforeAck = false;
    String correlationId = "";
}
