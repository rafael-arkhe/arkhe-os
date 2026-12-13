# Observabilidade com OpenTelemetry Collector Sidecar e Logs JSON

Esta arquitetura padroniza a observabilidade dos serviços Rust do `arkhe-os` (`arkhe-os-core` e `arkhe-ai-mcp`) sem adicionar dependências pesadas de exportação OTLP (`opentelemetry-otlp` ou cliente `reqwest` bloqueante) nos binários individuais.

## Arquitetura

1. **Logs JSON leves nos serviços Rust**:
   - Os serviços `arkhe-os-core` e `arkhe-ai-mcp` utilizam apenas `tracing` e `tracing-subscriber` (com features `env-filter` e `json`) para emitir logs estruturados em JSON delimitado por nova linha (`NDJSON`) em `stdout`.
   - O middleware HTTP (`arkhe_os_core::telemetry::http_trace_middleware`) lê o cabeçalho W3C `traceparent` de entrada e anexa `trace_id` e `parent_span_id` ao span raiz da requisição.
   - Query strings, corpos de requisição, JWTs e tokens secretos nunca são registrados nos logs JSON.

2. **Proxy de borda com OpenTelemetry (`edge-proxy`)**:
   - O proxy reverso Envoy (`ops/otel/envoy.yaml`) fica à frente dos serviços HTTP (`arkhe-os:8080` e `arkhe-mcp:8081`), gera ou propaga cabeçalhos W3C `traceparent` e exporta spans HTTP de entrada e saída para o `otel-collector` via OTLP gRPC (`otel-collector:4317`).

3. **OpenTelemetry Collector (`otel-collector`)**:
   - Executa `otel/opentelemetry-collector-contrib` (`ops/otel/collector-config.yaml`) com receptor `otlp` (gRPC `:4317` e HTTP `:4318`) e receptor `filelog`.
   - O receptor `filelog` lê os logs JSON de `stdout` dos contêineres, faz o parse do JSON e mapeia `trace_id` e `parent_span_id` diretamente para o contexto de trace dos registros de log OTLP.

4. **Modo autônomo (standalone)**:
   - Todos os serviços executam normalmente sem proxy sidecar ou OpenTelemetry Collector, gravando logs JSON válidos diretamente em `stdout`.

## Limitações conhecidas de observabilidade

Para manter tempos de compilação reduzidos e binários enxutos sem `opentelemetry-otlp`, esta arquitetura **não** emite spans filhos internos (*in-process child spans*) para:

- Consultas de banco de dados;
- Provas criptográficas e verificações de assinaturas;
- Comunicação IPC por socket Unix (como no `arkhe-jules-daemon`);
- Saltos internos de malha P2P.

A correlação distribuída cobre os limites HTTP (via proxy de borda) e todos os logs estruturados emitidos pelos serviços que carregam `trace_id`.
