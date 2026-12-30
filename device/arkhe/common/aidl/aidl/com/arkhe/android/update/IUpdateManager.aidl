package com.arkhe.android.update;

import com.arkhe.android.update.ArkheError;
import com.arkhe.android.update.ArkheServiceHealth;
import com.arkhe.android.update.IArkheUpdateCallback;
import com.arkhe.android.update.IUpdateObserver;
import com.arkhe.android.update.UpdateEvent;
import com.arkhe.android.update.UpdateSnapshot;

/**
 * Interface principal somente-leitura e de registro de observadores/callbacks.
 * Nao expoe metodos de aplicacao de payload, mutacao de slot de boot ou controle de OTA.
 */
interface IUpdateManager {
    UpdateSnapshot getCurrentSnapshot();
    ArkheServiceHealth getServiceHealth();
    UpdateEvent[] getRecentEvents(int maxCount);
    ArkheError registerObserver(in IUpdateObserver observer);
    ArkheError unregisterObserver(in IUpdateObserver observer);
    ArkheError registerCallback(in IArkheUpdateCallback callback);
    ArkheError unregisterCallback(in IArkheUpdateCallback callback);
}
