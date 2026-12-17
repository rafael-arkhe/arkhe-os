use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};

#[cfg(unix)]
#[test]
fn arkhe_mcp_serves_health_and_exits_cleanly_on_sigterm() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-mcp"))
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_PID")
        .env("ARKHE_MCP_ADDR", "127.0.0.1:0")
        .env(
            "ARKHE_MCP_TOKEN",
            "lifecycle-test-mcp-token-with-at-least-32-bytes",
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-mcp");

    let stdout = child.stdout.take().expect("stdout ausente");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut bound_addr = None;

    for _ in 0..10 {
        line.clear();
        let n = reader.read_line(&mut line).expect("falha ao ler stdout");
        if n == 0 {
            break;
        }
        if let Some(idx) = line.find("127.0.0.1:") {
            let candidate: String = line[idx..]
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == ':')
                .collect();
            bound_addr = Some(candidate);
            break;
        }
    }

    let addr = bound_addr.expect("arkhe-mcp não imprimiu endereço vinculado");

    let probe_status = Command::new(env!("CARGO_BIN_EXE_arkhe-mcp"))
        .arg("--probe-readyz")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_PID")
        .env("ARKHE_MCP_ADDR", &addr)
        .status()
        .expect("falha ao executar --probe-readyz");
    assert!(
        probe_status.success(),
        "arkhe-mcp --probe-readyz falhou contra instância saudável: {probe_status:?}"
    );

    let mut stream = TcpStream::connect(&addr).expect("falha ao conectar ao arkhe-mcp");
    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .expect("falha ao enviar requisição /health");
    let mut response = String::new();
    stream
        .read_to_string(&mut response)
        .expect("falha ao ler resposta /health");
    assert!(
        response.contains("200 OK") && response.ends_with("OK"),
        "resposta inesperada de /health: {response:?}"
    );

    let kill_status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .expect("falha ao enviar SIGTERM");
    assert!(kill_status.success(), "falha ao enviar SIGTERM");

    let status = child
        .wait()
        .expect("falha ao aguardar encerramento do arkhe-mcp");
    assert!(
        status.success(),
        "arkhe-mcp não encerrou com código 0 após SIGTERM: {status:?}"
    );
}

#[test]
fn arkhe_mcp_exits_nonzero_without_panicking_on_bind_conflict() {
    let occupied = TcpListener::bind("127.0.0.1:0").expect("falha ao reservar porta");
    let addr = occupied.local_addr().expect("endereço local");

    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-mcp"))
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_PID")
        .env("ARKHE_MCP_ADDR", addr.to_string())
        .output()
        .expect("falha ao executar arkhe-mcp");

    assert!(
        !output.status.success(),
        "arkhe-mcp deveria falhar ao tentar vincular porta já ocupada"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("panicked"),
        "arkhe-mcp não deve entrar em pânico ao falhar no bind: {stderr}"
    );
    assert!(
        stderr.contains("arkhe-mcp: erro:"),
        "erro estruturado esperado em stderr: {stderr}"
    );
}
