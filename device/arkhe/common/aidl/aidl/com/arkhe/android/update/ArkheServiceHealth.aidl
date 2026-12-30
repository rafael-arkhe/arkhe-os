package com.arkhe.android.update;

/**
 * Estado de saude operacional observado do plano de observacao de atualizacoes.
 */
@Backing(type="int")
enum ArkheServiceHealth {
    HEALTH_UNKNOWN = 0,
    HEALTH_OK = 1,
    HEALTH_DEGRADED = 2,
    HEALTH_FAIL_CLOSED = 3,
    HEALTH_QUARANTINED = 4,
}
