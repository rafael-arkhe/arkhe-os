use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use tempfile::TempDir;

#[cfg(unix)]
#[test]
fn arkhe_wormgraph_initializes_data_dir_and_exits_cleanly_on_sigterm() {
    let tmp = TempDir::new().expect("falha ao criar diretório temporário");
    let data_dir = tmp.path().join("wormgraph");

    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-wormgraph");

    let stdout = child.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;

    for _ in 0..20 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if line.contains("arkhe-wormgraph inicializado") {
            ready = true;
            break;
        }
    }

    assert!(ready, "arkhe-wormgraph não sinalizou inicialização");
    assert!(
        data_dir.is_dir(),
        "diretório de dados do wormgraph não foi criado"
    );
    assert!(
        data_dir
            .join(arkhe_os_wormgraph::wal::DB_FILE_NAME)
            .is_file(),
        "banco SQLite WAL não foi criado em {}",
        data_dir.display()
    );

    // Uma segunda instância apontando para o mesmo diretório deve falhar imediatamente.
    let second = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .output()
        .expect("falha ao executar segunda instância de arkhe-wormgraph");
    assert!(
        !second.status.success(),
        "segunda instância concorrente de arkhe-wormgraph deveria falhar pelo bloqueio exclusivo"
    );

    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM");

    let status = child
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-wormgraph");
    assert!(
        status.success(),
        "arkhe-wormgraph não encerrou com código 0 após SIGTERM: {status:?}"
    );
}

#[cfg(unix)]
#[test]
fn arkhe_wormgraph_rejects_second_instance_on_same_data_dir() {
    let tmp = TempDir::new().expect("falha ao criar diretório temporário");
    let data_dir = tmp.path().join("wormgraph");

    let mut first = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar primeira instância do arkhe-wormgraph");

    let stdout = first.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;

    for _ in 0..20 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if line.contains("arkhe-wormgraph inicializado") {
            ready = true;
            break;
        }
    }
    assert!(ready, "primeira instância não sinalizou inicialização");

    let second = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .output()
        .expect("falha ao iniciar segunda instância do arkhe-wormgraph");

    assert!(
        !second.status.success(),
        "segunda instância deveria falhar pelo bloqueio exclusivo do WAL SQLite"
    );

    let kill_status = Command::new("kill")
        .args(["-TERM", &first.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM");

    let status = first
        .wait()
        .expect("falha ao aguardar encerramento da primeira instância");
    assert!(status.success());
}
