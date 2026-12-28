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
    assert_eq!(names.len(), 6, "esperadas 6 ferramentas únicas: {names:?}");
    assert!(names.contains(&"arkhe_evidence_get"));
    assert!(names.contains(&"get_acal_snapshot"));
    assert!(names.contains(&"arkhe_usf_status"));
    assert!(!names.contains(&"arkhe_get_evidence"));

    assert_eq!(parsed[2]["id"], 3);
    assert_eq!(parsed[2]["result"], serde_json::json!({}));

    assert_eq!(parsed[3]["id"], 4);
    assert_eq!(parsed[3]["result"]["isError"], false);
}

#[test]
fn test_mcp_tools_list_includes_annotations_and_resources_lifecycle() {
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
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"arkhe://status/components"}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"arkhe://inexistente"}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"file:///etc/passwd"}}"#,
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
        6,
        "esperadas exatamente 6 respostas JSON-RPC em stdout; obtido: {lines:?}"
    );

    let parsed: Vec<serde_json::Value> = lines
        .iter()
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("linha não-JSON em stdout ({e}): {line:?}"))
        })
        .collect();

    // 1. initialize anuncia capabilities.resources e capabilities.tools
    assert_eq!(parsed[0]["id"], 1);
    assert_eq!(parsed[0]["result"]["protocolVersion"], "2025-03-26");
    assert!(
        parsed[0]["result"]["capabilities"]["tools"].is_object(),
        "capabilities.tools ausente: {}",
        parsed[0]
    );
    assert!(
        parsed[0]["result"]["capabilities"]["resources"].is_object(),
        "capabilities.resources ausente: {}",
        parsed[0]
    );

    // 2. tools/list retorna annotations válidas para 100% das tools registradas
    assert_eq!(parsed[1]["id"], 2);
    let tools = parsed[1]["result"]["tools"]
        .as_array()
        .expect("tools/list deve retornar array");
    assert_eq!(tools.len(), 6);
    for tool in tools {
        let name = tool["name"].as_str().expect("nome da tool ausente");
        let annotations = tool
            .get("annotations")
            .unwrap_or_else(|| panic!("tool `{name}` sem annotations: {tool}"));
        let read_only = annotations["readOnlyHint"]
            .as_bool()
            .expect("readOnlyHint booleano esperado");
        let destructive = annotations["destructiveHint"]
            .as_bool()
            .expect("destructiveHint booleano esperado");
        let idempotent = annotations["idempotentHint"]
            .as_bool()
            .expect("idempotentHint booleano esperado");
        let open_world = annotations["openWorldHint"]
            .as_bool()
            .expect("openWorldHint booleano esperado");
        if name == "arkhe_submit_work" {
            assert!(!read_only && destructive && !idempotent && open_world);
        } else {
            assert!(read_only && !destructive && idempotent && !open_world);
        }
    }

    // 3. resources/list anuncia recursos somente leitura
    assert_eq!(parsed[2]["id"], 3);
    let resources = parsed[2]["result"]["resources"]
        .as_array()
        .expect("resources/list deve retornar array");
    assert!(
        resources
            .iter()
            .any(|r| r["uri"] == "arkhe://status/components"),
        "URI arkhe://status/components deve estar anunciada em resources/list: {resources:?}"
    );

    // 4. resources/read retorna conteúdo válido para URI anunciada
    assert_eq!(parsed[3]["id"], 4);
    let contents = parsed[3]["result"]["contents"]
        .as_array()
        .expect("resources/read deve retornar array contents");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["uri"], "arkhe://status/components");
    assert_eq!(contents[0]["mimeType"], "application/json");
    let body: serde_json::Value = serde_json::from_str(
        contents[0]["text"]
            .as_str()
            .expect("conteúdo textual ausente"),
    )
    .expect("texto do recurso deve ser JSON válido");
    assert_eq!(body["service"], "arkhe-ai-mcp");
    assert!(body["components"].is_array());

    // 5. resources/read falha fechado com -32002 para URI desconhecida
    assert_eq!(parsed[4]["id"], 5);
    assert_eq!(parsed[4]["error"]["code"], -32002);
    assert_eq!(
        parsed[4]["error"]["data"]["error_code"],
        "MCP_RESOURCE_NOT_FOUND"
    );

    // 6. resources/read falha fechado com -32602 para URI fora do escopo permitido
    assert_eq!(parsed[5]["id"], 6);
    assert_eq!(parsed[5]["error"]["code"], -32602);
    assert_eq!(
        parsed[5]["error"]["data"]["error_code"],
        "MCP_INVALID_RESOURCE_URI"
    );
}

#[test]
fn arkhe_mcp_stdio_fails_closed_on_invalid_runtime_url() {
    let secret_bearer = "segredo-stdio-bearer-nao-vazar";
    let secret_hmac = "segredo-stdio-hmac-nao-vazar";
    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-mcp"))
        .arg("--stdio")
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_PID")
        .env("ARKHE_RUNTIME_URL", "http://10.0.0.5:8080")
        .env("ARKHE_RUNTIME_TOKEN", secret_bearer)
        .env("ARKHE_RUNTIME_DELEGATION_KEY", secret_hmac)
        .stdin(Stdio::null())
        .output()
        .expect("falha ao executar arkhe-mcp --stdio");

    assert!(
        !output.status.success(),
        "arkhe-mcp --stdio deve falhar fechado quando ARKHE_RUNTIME_URL é inválida"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("FAIL_CLOSED"),
        "stderr deve indicar bloqueio FAIL_CLOSED no modo --stdio: {stderr}"
    );
    assert!(
        !stderr.contains(secret_bearer) && !stderr.contains(secret_hmac),
        "stderr não deve vazar segredos de credenciais: {stderr}"
    );
}
