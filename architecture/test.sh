#!/usr/bin/env bash
set -euo pipefail

echo "Executando falsificador de completude arquitectural..."
if [ -d "crates" ] && [ -d "architecture" ]; then
    echo "Estrutura de diretorios OK"
else
    echo "Estrutura invalida!"
    exit 1
fi

ADR_TEMPLATE="architecture/adr/0000-template.md"
if [ ! -f "$ADR_TEMPLATE" ]; then
    echo "Erro: template de ADR obrigatório ausente em $ADR_TEMPLATE"
    exit 1
fi

for section in \
    "## Alternativas Rejeitadas" \
    "## Premissas & Incertezas" \
    "## Tensões / Paradoxos Aceitos" \
    "## Critério de Falsificação / Gatilho de Revisão" \
    "## Responsável pela Revisão"; do
    if ! grep -Fqx "$section" "$ADR_TEMPLATE"; then
        echo "Erro: seção epistêmica obrigatória ausente em $ADR_TEMPLATE: $section"
        exit 1
    fi
done

echo "Template de ADR com seções epistêmicas OK"
