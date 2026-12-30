# Guia de Instalação e Execução para PC / Servidores

Este guia descreve os passos para compilar, instalar e implantar o Arkhe OS e o Servidor MCP de IA em ambientes Desktop e Servidor (Linux, macOS, Windows).

---

## 1. Métodos de Instalação

### Opção A: Instalação Automática via Script (Recomendado)

O script `scripts/install-pc.sh` compila os binários em modo release, copia-os para o diretório executável do sistema e cria o arquivo de configuração de referência.

```bash
# Executar o instalador
bash scripts/install-pc.sh
```

Arquivos instalados:
- `/usr/local/bin/arkhe-os` — Executável do Kernel e serviços do SO
- `/usr/local/bin/arkhe-mcp` — Executável do Servidor MCP de IA
- `/etc/arkhe/config.toml` — Configuração do nó

---

### Opção B: Compilação Manual via Cargo

```bash
# 1. Compilar todo o workspace em modo release
cargo build --release --workspace

# 2. Os binários estarão disponíveis em:
# ./target/release/arkhe-os
# ./target/release/arkhe-mcp
```

---

### Opção C: Implantação via Docker / Docker Compose

Para ambientes de produção ou servidores VPS sem dependência direta do ambiente do sistema hospedeiro:

```bash
# Iniciar os contêineres do Arkhe OS e Servidor MCP
docker compose up -d

# Verificar o status dos serviços
docker compose ps

# Verificar logs em tempo real
docker compose logs -f
```

---

## 2. Configuração de Serviço no Systemd (Linux)

Para manter o Arkhe OS rodando continuamente em segundo plano em servidores Linux, crie os seguintes serviços systemd:

### `/etc/systemd/system/arkhe-os.service`
```ini
[Unit]
Description=Arkhe OS Kernel Daemon
After=network.target

[Service]
Type=simple
User=arkhe
ExecStart=/usr/local/bin/arkhe-os
Restart=always
RestartSec=5
Environment=ARKHE_TRUST_ANCHOR=arkhe:reference-node-2026
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
```

### `/etc/systemd/system/arkhe-mcp.service`
```ini
[Unit]
Description=Arkhe AI MCP Server
After=arkhe-os.service
Requires=arkhe-os.service

[Service]
Type=simple
User=arkhe
ExecStart=/usr/local/bin/arkhe-mcp
Restart=always
RestartSec=5
Environment=ARKHE_TRUST_ANCHOR=arkhe:reference-node-2026
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
```

Ativar e iniciar os serviços:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now arkhe-os
sudo systemctl enable --now arkhe-mcp
```

---

## 3. Geração de Volume ISO 9660 via `arkhe-iso` (Não-Bootável)

> **AVISO EPISTÊMICO (`AOS-I20` — `BUILD_PIPELINE=NOT_IMPLEMENTED`, `BOOTABLE_ISO=NOT_IMPLEMENTED`)**
>
> Atualmente, a crate `arkhe-iso` (`crates/arkhe-iso/src/builder.rs`) gera **exclusivamente um volume ISO 9660 mínimo não-bootável** (estrutura básica de 21 setores com PVD, diretório raiz e tabelas de caminho, **sem bootloader Limine/GRUB, sem kernel, sem `initramfs` e sem `rootfs`**).
>
> - O pipeline de build de distribuição Linux e a geração de mídia bootável bare-metal/VM ainda não estão implementados (`BUILD_PIPELINE=NOT_IMPLEMENTED`, `BOOTABLE_ISO=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`).
> - A arquitetura normativa pré-implementação e os bloqueios para geração futura de imagens inicializáveis estão definidos em [`docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md`](contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md).

### Gerar Volume ISO 9660 Mínimo (Não-Bootável — Inspeção/Teste)
```bash
# Compilar e executar a crate arkhe-iso (produz volume ISO 9660 não-bootável)
cargo run -p arkhe-iso -- build
```

> **Nota:** o arquivo gerado por `arkhe-iso` **não é bootável** em pendrive USB, Ventoy, QEMU, VirtualBox ou VMware. Qualquer teste de inicialização bare-metal/VM permanece bloqueado até o fechamento dos bloqueios `AL-B04` e `AL-B05` em `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`.
