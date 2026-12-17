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

#[test]
fn arkhe_mcp_stdio_completes_initialize_tools_list_and_ping_roundtrip() {
    use serde_json::Value;
    use std::time::{Duration, Instant};

    let mut child = Command::new(env!("CARGO_BIN_EXE_arkhe-mcp"))
        .arg("--stdio")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_PID")
        .env_remove("ARKHE_RUNTIME_URL")
        .env_remove("ARKHE_MCP_TOKEN")
        .env("ARKHE_MCP_ADDR", "127.0.0.1:0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("falha ao iniciar arkhe-mcp --stdio");

    {
        let mut stdin = child.stdin.take().expect("stdin ausente");
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":1,"method":"initialize"}}"#)
            .expect("falha ao enviar initialize");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
        )
        .expect("falha ao enviar notifications/initialized");
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#)
            .expect("falha ao enviar tools/list");
        writeln!(stdin, r#"{{"jsonrpc":"2.0","id":3,"method":"ping"}}"#)
            .expect("falha ao enviar ping");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"arkhe_status"}}}}"#
        )
        .expect("falha ao enviar tools/call");
        stdin.flush().expect("falha ao descarregar stdin");
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child
            .try_wait()
            .expect("falha ao consultar status do filho")
        {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "arkhe-mcp --stdio não encerrou após EOF em stdin (possivelmente ignorou --stdio)"
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    };

    let mut stdout_buf = String::new();
    if let Some(mut out) = child.stdout.take() {
        out.read_to_string(&mut stdout_buf)
            .expect("falha ao ler stdout");
    }
    let mut stderr_buf = String::new();
    if let Some(mut err) = child.stderr.take() {
        err.read_to_string(&mut stderr_buf)
            .expect("falha ao ler stderr");
    }

    assert!(
        status.success(),
        "arkhe-mcp --stdio falhou com status {status:?}; stderr: {stderr_buf}"
    );

    let lines: Vec<&str> = stdout_buf
        .lines()
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        lines.len(),
        4,
        "esperadas exatamente 4 respostas JSON-RPC em stdout (sem logs de tracing); obtido: {lines:?}"
    );

    let parsed: Vec<Value> = lines
        .iter()
        .map(|line| {
            let val: Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("linha inválida em stdout ({e}): {line}"));
            assert_eq!(
                val["jsonrpc"], "2.0",
                "stdout deve conter apenas quadros JSON-RPC 2.0: {val}"
            );
            val
        })
        .collect();

    assert_eq!(parsed[0]["id"], 1);
    assert_eq!(parsed[0]["result"]["serverInfo"]["name"], "arkhe-os");

    assert_eq!(parsed[1]["id"], 2);
    let tools = parsed[1]["result"]["tools"]
        .as_array()
        .expect("tools deve ser um array");
    assert_eq!(
        tools.len(),
        4,
        "tools/list deve expor exatamente 4 ferramentas únicas"
    );
    assert!(tools.iter().any(|t| t["name"] == "arkhe_evidence_get"));
    assert!(!tools.iter().any(|t| t["name"] == "arkhe_get_evidence"));

    assert_eq!(parsed[2]["id"], 3);
    assert_eq!(parsed[2]["result"], serde_json::json!({}));

    assert_eq!(parsed[3]["id"], 4);
    assert_eq!(parsed[3]["result"]["isError"], false);
}
