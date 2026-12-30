package com.arkhe.android.update;

import com.arkhe.android.update.ArkheError;
import com.arkhe.android.update.ArkheServiceHealth;
import com.arkhe.android.update.UpdateEvent;
import com.arkhe.android.update.UpdateSnapshot;

/**
 * Interface de observacao assincrona somente-leitura.
 * Proibida qualquer operacao de escrita ou mutacao de boot/OTA.
 */
oneway interface IUpdateObserver {
    void onUpdateEvent(in UpdateEvent event);
    void onSnapshotChanged(in UpdateSnapshot snapshot);
    void onHealthChanged(ArkheServiceHealth health, ArkheError error);
}
