# arkhe-cli-tui

Terminal UI para o Arkhe OS.

## Telas

| ID | Nome | Conteúdo |
|:---|:---|:---|
| T1 | Dashboard | Veredicto global, âncora, budget, métricas |
| T2 | Gates | Pipeline de 4 gates com estado e hash |
| T3 | WormGraph | Ledger append-only com scroll e detalhe |
| T4 | Invariantes | Tabela de invariantes com falsificador |
| T5 | Inferir | Prompt, custo antes da execução, resultado |

## Invariantes

| ID | Enunciado | Falsificador |
|:---|:---|:---|
| `INV-TUI-01` | Estado ∈ {6 canônicos} | `status_is_closed_enum` |
| `INV-TUI-02` | Gate stub é Nonexistent | `gate_stub_is_nonexistent_never_verified` |
| `INV-TUI-03` | Custo mostrado antes de executar | `cost_shown_before_execution` |
| `INV-TUI-04` | Hash truncado em lista, completo em detalhe | `truncated_in_list_full_in_detail` |
| `INV-TUI-05` | Cor nunca sozinha | `colour_never_alone` |

## Uso

A inicialização do `arkhe-tui` é *fail-closed*: executar `arkhe-tui` sem argumentos e sem `ARKHE_OS_URL` definida exibe uma orientação localizada em `stderr` e encerra com código de saída diferente de zero. Informe explicitamente um endpoint ao vivo ou a flag `--demo`:

```bash
# Conectar ao arkhe-os-core ao vivo via flag explícita
cargo run -p arkhe-cli-tui -- --endpoint http://127.0.0.1:8080

# Conectar também ao arkhe-runtime (/v1/work) para inferência ao vivo
cargo run -p arkhe-cli-tui -- --endpoint http://127.0.0.1:8080 --runtime-url http://127.0.0.1:8090

# Conectar via variáveis de ambiente
ARKHE_OS_URL=http://127.0.0.1:8080 ARKHE_RUNTIME_URL=http://127.0.0.1:8090 cargo run -p arkhe-cli-tui

# Pré-visualizar offline com dados simulados e banner [DEMO]
cargo run -p arkhe-cli-tui -- --demo
```

Variáveis de ambiente suportadas no modo ao vivo:
- `ARKHE_OS_URL` — endpoint HTTP do `arkhe-os-core` (sobrescrito por `--endpoint`)
- `ARKHE_RUNTIME_URL` — endpoint HTTP do `arkhe-runtime` para `/v1/work` (sobrescrito por `--runtime-url`)
- `ARKHE_TRUST_ANCHOR` — âncora de confiança opcional quando não informada pelo nó
- `ARKHE_RUNTIME_TOKEN` — token Bearer opcional para autenticação no `arkhe-runtime`

Em modo `--demo`, todas as cinco telas exibem um banner persistente `[DEMO]` no topo e as saídas/hashes da tela de inferência são identificados como dados e digests de demonstração (calculados via `blake3`).

Teclas:
- `Tab` / `BackTab` — navegar entre telas
- `1`-`5` — ir para tela específica
- `↑` `↓` / `j` `k` — scroll
- `Enter` — abrir detalhe
- `Esc` — fechar detalhe / voltar / sair
- `q` / `Ctrl+C` — sair

## Integração

No modo ao vivo (`--endpoint` ou `ARKHE_OS_URL`), o binário usa `RuntimeDataSource` consultando `GET /health` e `GET /status` do `arkhe-os-core` (e `POST /v1/work` no `arkhe-runtime` quando `--runtime-url` / `ARKHE_RUNTIME_URL` está configurado). Quando o servidor está inacessível, o cliente permanece em modo fail-closed desconectado exibindo o banner `[DESCONECTADO]` / `[DISCONNECTED]` sem recorrer a dados simulados. `MockDataSource::demo()` só é ativado explicitamente com `--demo`.

## Licença

MIT OR Apache-2.0.
