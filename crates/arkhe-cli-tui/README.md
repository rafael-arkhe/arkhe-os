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

> **Status: preview não lançado (apenas desenvolvimento local de UI).**
> O binário `arkhe-tui` não é distribuído nos pacotes de release de produção nem nas imagens de produção porque ainda não possui integração com um nó ativo do `arkhe-os-core`.

Executar `arkhe-tui` sem argumentos exibe um aviso em `stderr` e encerra com código de saída diferente de zero. Para abrir a interface com dados sintéticos (`MockDataSource::demo()`), informe explicitamente a flag `--demo`:

```bash
cargo run -p arkhe-cli-tui -- --demo
```

Em modo `--demo`, todas as cinco telas exibem um banner persistente `[DEMO]` no topo e as saídas/hashes da tela de inferência são identificados como dados e digests de demonstração (calculados via `blake3`).

Teclas:
- `Tab` / `BackTab` — navegar entre telas
- `1`-`5` — ir para tela específica
- `↑` `↓` / `j` `k` — scroll
- `Enter` — abrir detalhe
- `Esc` — fechar detalhe / sair
- `q` — sair

## Integração

O binário atualmente utiliza apenas `MockDataSource::demo()` por meio da flag `--demo`. Para integração futura com o `arkhe-os-core` real, será necessário implementar a trait `DataSource` conectada aos dados ativos do sistema.

## Licença

MIT OR Apache-2.0.
