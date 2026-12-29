use std::fs;
use std::path::Path;

/// Guarda terminológica de `ARKHE-OS-ARCHITECTURE-v0.1 §2.4` e `AOS-I20`:
/// `docs/ARCHITECTURE.md` não pode usar a denominação indevida "Kernel Arkhe"
/// e deve descrever `arkhe-os-core` com o nome canônico `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`.
#[test]
fn forbids_arkhe_kernel_misnomer_in_architecture_doc() {
    let doc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ARCHITECTURE.md");
    let content = fs::read_to_string(&doc_path)
        .expect("falha ao ler docs/ARCHITECTURE.md para validação terminológica");

    let forbidden = "kernel arkhe";
    assert!(
        !content.to_lowercase().contains(forbidden),
        "docs/ARCHITECTURE.md não pode conter a denominação proibida \"Kernel Arkhe\" \
         (violação de ARKHE-OS-ARCHITECTURE-v0.1 §2.4 e AOS-I20)"
    );

    let canonical_name = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE";
    let has_canonical_core_entry = content
        .lines()
        .any(|line| line.contains("arkhe-os-core") && line.contains(canonical_name));
    assert!(
        has_canonical_core_entry,
        "docs/ARCHITECTURE.md deve descrever `arkhe-os-core` com o nome obrigatório \
         `{canonical_name}` (ARKHE-OS-ARCHITECTURE-v0.1 §2.4 e AOS-I20)"
    );
}
