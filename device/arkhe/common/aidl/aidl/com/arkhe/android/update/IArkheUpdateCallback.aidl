package com.arkhe.android.update;

import com.arkhe.android.update.ArkheError;
import com.arkhe.android.update.ArkheUpdateState;
import com.arkhe.android.update.UpdateEvent;

/**
 * Callback oneway para notificacoes de persistencia transacional e transicoes fail-closed.
 * Proibida qualquer operacao de escrita ou mutacao de boot/OTA.
 */
oneway interface IArkheUpdateCallback {
    void onEventPersisted(in UpdateEvent event);
    void onStateTransitioned(ArkheUpdateState previousState, ArkheUpdateState currentState, long sequenceNumber);
    void onFailClosed(ArkheError error, long sequenceNumber);
}
