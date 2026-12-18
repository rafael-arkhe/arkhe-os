use std::collections::HashSet;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[test]
fn arkhe_verify_health_flag_succeeds() {
    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .arg("--health")
        .output()
        .expect("falha ao executar arkhe-verify --health");

    assert!(
        output.status.success(),
        "arkhe-verify --health falhou: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn arkhe_verify_boot_check_flag_succeeds() {
    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .arg("--boot-check")
        .output()
        .expect("falha ao executar arkhe-verify --boot-check");

    assert!(
        output.status.success(),
        "arkhe-verify --boot-check falhou: stdout={}, stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[test]
fn arkhe_verify_daemon_exits_cleanly_on_sigterm() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-verify"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar daemon arkhe-verify");

    let stdout = child.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;

    for _ in 0..10 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if line.contains("daemon ativo") {
            ready = true;
            break;
        }
    }
    assert!(ready, "daemon arkhe-verify não sinalizou prontidão");

    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM ao daemon");

    let status = child
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-verify");
    assert!(
        status.success(),
        "arkhe-verify não encerrou com código 0 após SIGTERM: {status:?}"
    );
}

fn collect_workspace_binaries(workspace_root: &Path) -> HashSet<String> {
    let mut binaries = HashSet::new();
    let crates_dir = workspace_root.join("crates");
    for entry in fs::read_dir(&crates_dir).expect("falha ao listar crates/") {
        let entry = entry.expect("entrada inválida em crates/");
        let crate_path = entry.path();
        let manifest_path = crate_path.join("Cargo.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let manifest = fs::read_to_string(&manifest_path).expect("falha ao ler Cargo.toml");

        let mut in_bin_section = false;
        let mut package_name: Option<String> = None;
        let mut in_package_section = false;

        for raw_line in manifest.lines() {
            let line = raw_line.trim();
            if line.starts_with("[[bin]]") {
                in_bin_section = true;
                in_package_section = false;
                continue;
            }
            if line == "[package]" {
                in_package_section = true;
                in_bin_section = false;
                continue;
            }
            if line.starts_with('[') {
                in_bin_section = false;
                in_package_section = false;
                continue;
            }
            if let Some(rest) = line.strip_prefix("name") {
                if let Some(val) = rest.trim().strip_prefix('=') {
                    let name = val.trim().trim_matches('"').to_string();
                    if in_bin_section {
                        binaries.insert(name);
                    } else if in_package_section {
                        package_name = Some(name);
                    }
                }
            }
        }

        if crate_path.join("src/main.rs").is_file() {
            if let Some(name) = package_name {
                binaries.insert(name);
            }
        }

        let bin_dir = crate_path.join("src/bin");
        if bin_dir.is_dir() {
            for bin_entry in fs::read_dir(&bin_dir).expect("falha ao listar src/bin") {
                let bin_path = bin_entry.expect("entrada inválida em src/bin").path();
                if bin_path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    if let Some(stem) = bin_path.file_stem().and_then(|s| s.to_str()) {
                        binaries.insert(stem.to_string());
                    }
                }
            }
        }
    }
    binaries
}

#[test]
fn systemd_units_reference_existing_workspace_binaries_and_valid_config() {
    let workspace_root: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("raiz do workspace")
        .to_path_buf();

    let workspace_bins = collect_workspace_binaries(&workspace_root);
    let systemd_dir = workspace_root.join("packaging/arkhe-os/etc/systemd/system");

    let mut checked_units = 0usize;
    for entry in fs::read_dir(&systemd_dir).expect("falha ao listar unidades systemd") {
        let path = entry.expect("entrada inválida").path();
        if path.extension().and_then(|e| e.to_str()) != Some("service") {
            continue;
        }
        checked_units += 1;
        let content = fs::read_to_string(&path).expect("falha ao ler unidade systemd");
        for line in content.lines() {
            if let Some(cmd) = line.trim().strip_prefix("ExecStart=") {
                let exec_path = cmd.split_whitespace().next().unwrap_or("");
                if let Some(bin_name) = exec_path.strip_prefix("/usr/bin/") {
                    assert!(
                        workspace_bins.contains(bin_name),
                        "unidade {} referencia binário ausente '{}'; disponíveis: {:?}",
                        path.display(),
                        bin_name,
                        workspace_bins
                    );
                }
            }
        }
    }
    assert!(
        checked_units >= 5,
        "esperado ao menos 5 unidades .service, encontrado {checked_units}"
    );

    let health_unit =
        fs::read_to_string(systemd_dir.join("arkhe-health.service")).expect("arkhe-health.service");
    assert!(
        health_unit.contains("Type=oneshot"),
        "arkhe-health.service deve usar Type=oneshot"
    );

    let boot_unit = fs::read_to_string(systemd_dir.join("arkhe-boot-verify.service"))
        .expect("arkhe-boot-verify.service");
    assert!(
        boot_unit.contains("Type=oneshot"),
        "arkhe-boot-verify.service deve usar Type=oneshot"
    );

    let mcp_socket =
        fs::read_to_string(systemd_dir.join("arkhe-mcp.socket")).expect("arkhe-mcp.socket");
    assert!(
        mcp_socket.contains("ListenStream=8081"),
        "arkhe-mcp.socket deve escutar na porta 8081"
    );
    assert!(
        !mcp_socket.contains("ListenStream=8080"),
        "arkhe-mcp.socket não deve colidir com a porta 8080"
    );

    assert!(
        workspace_bins.contains("arkhe"),
        "workspace deve expor o binário unificado 'arkhe'; disponíveis: {:?}",
        workspace_bins
    );

    let debian_rules =
        fs::read_to_string(workspace_root.join("packaging/debian/rules")).expect("debian/rules");
    assert!(
        debian_rules.contains("cp target/release/arkhe debian/arkhe-os/usr/bin/"),
        "packaging/debian/rules deve copiar target/release/arkhe para debian/arkhe-os/usr/bin/"
    );
    assert!(
        debian_rules.contains("cp target/release/arkhe-* debian/arkhe-os/usr/bin/"),
        "packaging/debian/rules deve copiar target/release/arkhe-* para debian/arkhe-os/usr/bin/"
    );
}
