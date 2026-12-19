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
        let frames = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"arkhe_status"}}"#,
        ];
        for frame in frames {
            writeln!(stdin, "{frame}").expect("falha ao gravar quadro JSON-RPC em stdin");
        }
        stdin.flush().expect("falha ao descarregar stdin");
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        match child
            .try_wait()
            .expect("falha ao consultar estado do filho")
        {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("arkhe-mcp --stdio não encerrou após EOF em stdin (timeout de 5s)");
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    };

    let mut stdout_raw = String::new();
    child
        .stdout
        .take()
        .expect("stdout ausente")
        .read_to_string(&mut stdout_raw)
        .expect("falha ao ler stdout");
    let mut stderr_raw = String::new();
    child
        .stderr
        .take()
        .expect("stderr ausente")
        .read_to_string(&mut stderr_raw)
        .expect("falha ao ler stderr");

    assert!(
        status.success(),
        "arkhe-mcp --stdio encerrou com falha: {status:?}; stderr={stderr_raw}"
    );

    let lines: Vec<&str> = stdout_raw.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "esperadas exatamente 4 linhas JSON-RPC em stdout (zero logs/telemetria); obtido: {lines:?}"
    );

    let parsed: Vec<serde_json::Value> = lines
        .iter()
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("linha não-JSON em stdout ({e}): {line:?}"))
        })
        .collect();

    assert_eq!(parsed[0]["id"], 1);
    assert_eq!(parsed[0]["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(parsed[0]["result"]["serverInfo"]["name"], "arkhe-os");

    assert_eq!(parsed[1]["id"], 2);
    let tools = parsed[1]["result"]["tools"]
        .as_array()
        .expect("tools/list deve retornar array de ferramentas");
    let names: Vec<&str> = tools
        .iter()
        .filter_map(|t| t.get("name").and_then(serde_json::Value::as_str))
        .collect();
    assert_eq!(names.len(), 5, "esperadas 5 ferramentas únicas: {names:?}");
    assert!(names.contains(&"arkhe_evidence_get"));
    assert!(names.contains(&"get_acal_snapshot"));
    assert!(!names.contains(&"arkhe_get_evidence"));

    assert_eq!(parsed[2]["id"], 3);
    assert_eq!(parsed[2]["result"], serde_json::json!({}));

    assert_eq!(parsed[3]["id"], 4);
    assert_eq!(parsed[3]["result"]["isError"], false);
}
