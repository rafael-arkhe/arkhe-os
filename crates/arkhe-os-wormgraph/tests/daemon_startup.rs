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
        data_dir.join("wal.0").is_file(),
        "segmento WAL inicial não foi criado em {}",
        data_dir.display()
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
fn arkhe_wormgraph_rejects_second_concurrent_daemon_on_same_dir() {
    let tmp = TempDir::new().expect("falha ao criar diretório temporário");
    let data_dir = tmp.path().join("wormgraph-lock");

    let mut first = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar primeiro arkhe-wormgraph");

    let stdout = first.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut ready = false;
    for _ in 0..20 {
        line.clear();
        if reader.read_line(&mut line).expect("falha ao ler stdout") == 0 {
            break;
        }
        if line.contains("arkhe-wormgraph inicializado") {
            ready = true;
            break;
        }
    }
    assert!(ready, "primeiro arkhe-wormgraph não inicializou");

    // Segundo processo no mesmo diretório deve falhar imediatamente com o diretório bloqueado.
    let second_output = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .output()
        .expect("falha ao executar segundo arkhe-wormgraph");
    assert!(
        !second_output.status.success(),
        "segundo arkhe-wormgraph não deveria inicializar com o mesmo diretório bloqueado"
    );
    let stderr_text = String::from_utf8_lossy(&second_output.stderr);
    assert!(
        stderr_text.contains(&data_dir.display().to_string()),
        "stderr deve identificar o diretório bloqueado: {stderr_text}"
    );

    let _ = Command::new("kill")
        .args(["-TERM", &first.id().to_string()])
        .status();
    let status = first.wait().expect("falha ao aguardar primeiro daemon");
    assert!(status.success());
}

#[cfg(unix)]
#[tokio::test]
async fn arkhe_wormgraph_checkpoint_compaction_and_restart_restores_exact_chain() {
    use arkhe_os_wormgraph::wal::{WalConfig, WriteAheadLog, CHECKPOINT_FILENAME};
    use arkhe_os_wormgraph::WormGraph;

    let tmp = TempDir::new().expect("falha ao criar diretório temporário");
    let data_dir = tmp.path().join("wormgraph-compact");

    let config = WalConfig {
        dir: data_dir.clone(),
        sync_on_append: true,
        max_entries_per_segment: 2,
        max_retained_segments: 4,
        compact_after_segments: 2,
    };

    // Constrói referência completa (8 registros) e WAL com compactação após ultrapassar compact_after_segments.
    let mut reference_graph = WormGraph::new();
    {
        let mut wal = WriteAheadLog::open(config.clone()).expect("falha ao abrir WAL");

        // 5 registros -> wal.0 (2), wal.1 (2), wal.2 (1) => 2 segmentos selados (>= compact_after_segments).
        for idx in 0u64..5 {
            let payload = format!("evento-proveniencia-{idx}").into_bytes();
            wal.append(&payload).expect("falha ao anexar ao WAL");
            reference_graph
                .append(idx, payload, 0)
                .await
                .expect("falha ao anexar ao WormGraph");
        }

        assert!(
            wal.should_compact().expect("should_compact"),
            "WAL deve sinalizar compactação ao atingir compact_after_segments"
        );

        let (compacted_idx, removed) = reference_graph
            .checkpoint_and_compact(&mut wal)
            .await
            .expect("falha ao criar checkpoint e compactar")
            .expect("compactação deve produzir índice compactado");

        assert_eq!(compacted_idx, 2);
        assert_eq!(removed, vec![0, 1, 2]);
        assert!(data_dir.join(CHECKPOINT_FILENAME).is_file());
        for pruned in 0..=2 {
            assert!(
                !data_dir.join(format!("wal.{pruned}")).exists(),
                "segmento selado wal.{pruned} deveria ter sido removido"
            );
        }
        assert!(
            data_dir.join("wal.3").is_file(),
            "segmento ativo wal.3 deve permanecer intacto"
        );

        // Anexa mais 3 registros após o checkpoint (wal.3 e wal.4).
        for idx in 5u64..8 {
            let payload = format!("evento-proveniencia-{idx}").into_bytes();
            wal.append(&payload)
                .expect("falha ao anexar pós-checkpoint");
            reference_graph
                .append(idx, payload, 0)
                .await
                .expect("falha ao anexar pós-checkpoint ao WormGraph");
        }
    }

    // Verifica restauração programática exata da cadeia WormGraph via checkpoint + segmentos pós-checkpoint.
    {
        let (_wal, post_checkpoint_payloads) =
            WriteAheadLog::open_and_recover(config.clone()).expect("falha em open_and_recover");
        assert_eq!(
            post_checkpoint_payloads.len(),
            3,
            "somente os 3 payloads posteriores ao checkpoint devem ser reproduzidos"
        );

        let (mut restored_graph, compacted_idx) = WormGraph::load_checkpoint(&data_dir)
            .await
            .expect("falha ao carregar checkpoint")
            .expect("checkpoint.bin deve existir");
        assert_eq!(compacted_idx, 2);
        assert_eq!(restored_graph.len(), 5);

        let base_id = restored_graph.len() as u64;
        for (offset, payload) in post_checkpoint_payloads.into_iter().enumerate() {
            restored_graph
                .append(base_id + offset as u64, payload, 0)
                .await
                .expect("falha ao reidratar payload pós-checkpoint");
        }

        restored_graph
            .verify_chain()
            .expect("verify_chain deve passar após restauração");
        restored_graph
            .verify_canonical()
            .await
            .expect("verify_canonical deve passar após restauração");
        assert_eq!(
            restored_graph.chain(),
            reference_graph.chain(),
            "cadeia restaurada deve ser idêntica à cadeia original"
        );
    }

    // Reinicia o daemon arkhe-wormgraph e confirma carregamento do checkpoint e verificação dos 8 registros.
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_arkhe-wormgraph"))
        .env("ARKHE_WORMGRAPH_DIR", &data_dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-wormgraph após compactação");

    let stdout = daemon.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut saw_checkpoint = false;
    let mut saw_verified_8 = false;

    for _ in 0..30 {
        line.clear();
        if reader.read_line(&mut line).expect("falha ao ler stdout") == 0 {
            break;
        }
        if line.contains("checkpoint do WormGraph carregado") {
            saw_checkpoint = true;
        }
        if line.contains("arkhe-wormgraph inicializado") {
            let plain = strip_ansi(&line);
            if plain.contains("records=8") {
                saw_verified_8 = true;
            }
            break;
        }
    }

    assert!(
        saw_checkpoint,
        "daemon deve registrar carregamento do checkpoint"
    );
    assert!(
        saw_verified_8,
        "daemon deve inicializar com os 8 registros verificados (linha: {line})"
    );

    let _ = Command::new("kill")
        .args(["-TERM", &daemon.id().to_string()])
        .status();
    let status = daemon.wait().expect("falha ao aguardar daemon");
    assert!(status.success());
}

#[cfg(unix)]
fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for next in chars.by_ref() {
                if ('@'..='~').contains(&next) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}
