use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};

struct LspClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
    refresh_requests: usize,
}

impl LspClient {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ytl-lsp"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn ytl-lsp");
        let stdin = child.stdin.take().expect("server stdin");
        let stdout = BufReader::new(child.stdout.take().expect("server stdout"));
        Self {
            child,
            stdin,
            stdout,
            next_id: 1,
            refresh_requests: 0,
        }
    }

    fn send(&mut self, message: &Value) {
        let body = serde_json::to_vec(message).unwrap();
        write!(self.stdin, "Content-Length: {}\r\n\r\n", body.len()).unwrap();
        self.stdin.write_all(&body).unwrap();
        self.stdin.flush().unwrap();
    }

    fn read_message(&mut self) -> Value {
        let mut content_length = None;
        loop {
            let mut line = String::new();
            let read = self.stdout.read_line(&mut line).unwrap();
            assert!(read > 0, "language server closed stdout unexpectedly");
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                break;
            }
            if let Some((name, value)) = trimmed.split_once(':') {
                if name.eq_ignore_ascii_case("Content-Length") {
                    content_length = Some(value.trim().parse::<usize>().unwrap());
                }
            }
        }
        let content_length = content_length.expect("Content-Length header");
        let mut body = vec![0u8; content_length];
        self.stdout.read_exact(&mut body).unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }));

        loop {
            let message = self.read_message();
            let message_id = message.get("id").cloned();
            let response = message.get("method").and_then(Value::as_str).is_some();

            if response {
                if let Some(server_id) = message_id {
                    if message.get("method").and_then(Value::as_str)
                        == Some("workspace/codeLens/refresh")
                    {
                        self.refresh_requests += 1;
                    }
                    self.send(&json!({
                        "jsonrpc": "2.0",
                        "id": server_id,
                        "result": Value::Null,
                    }));
                }
                continue;
            }

            if message_id.clone().and_then(|id| id.as_i64()) == Some(id) {
                assert!(
                    message.get("error").is_none(),
                    "unexpected LSP error: {message}"
                );
                return message.get("result").cloned().unwrap_or(Value::Null);
            }
        }
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }));
    }

    fn wait_for_refresh_request(&mut self) {
        self.wait_for_request("workspace/codeLens/refresh");
        self.refresh_requests += 1;
    }

    fn wait_for_request(&mut self, expected_method: &str) {
        loop {
            let message = self.read_message();
            let method = message
                .get("method")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let message_id = message.get("id").cloned();
            if let Some(server_id) = message_id {
                if method.as_deref() == Some(expected_method) {
                    self.send(&json!({
                        "jsonrpc": "2.0",
                        "id": server_id,
                        "result": Value::Null,
                    }));
                    return;
                }
                if method.is_some() {
                    self.send(&json!({
                        "jsonrpc": "2.0",
                        "id": server_id,
                        "result": Value::Null,
                    }));
                }
            }
        }
    }
}

impl Drop for LspClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn lens_title_at_line(lenses: &Value, line: u64) -> &str {
    lenses
        .as_array()
        .expect("codeLens array")
        .iter()
        .find(|lens| lens["range"]["start"]["line"] == line)
        .and_then(|lens| lens["command"]["title"].as_str())
        .unwrap_or_else(|| panic!("missing code lens at line {line}: {lenses}"))
}

#[test]
fn code_lens_titles_follow_language_changes_and_request_refresh() {
    let mut client = LspClient::start();
    let initialize = client.request(
        "initialize",
        json!({
            "processId": std::process::id(),
            "rootUri": null,
            "capabilities": {
                "workspace": {
                    "codeLens": {
                        "refreshSupport": true
                    }
                }
            },
            "initializationOptions": {
                "ytl_language": "ru"
            }
        }),
    );
    assert_eq!(
        initialize["capabilities"]["codeLensProvider"]["resolveProvider"],
        false
    );
    client.notify("initialized", json!({}));

    let uri = "file:///C:/Users/Computer/ytl/tests/code_lens_language.ytl";
    let text = concat!(
        "Template one(ip > string):\n",
        "    ip ip\n",
        "\n",
        "Template many(ip > string):\n",
        "    ip ip\n",
        "\n",
        "Cvs: one(\"127.0.0.1\")\n",
        "Cvs2: many(\"127.0.0.2\")\n",
        "Cvs3: many(\"127.0.0.3\")\n",
    );
    client.notify(
        "textDocument/didOpen",
        json!({
            "textDocument": {
                "uri": uri,
                "languageId": "ytl",
                "version": 1,
                "text": text
            }
        }),
    );

    let before = client.request(
        "textDocument/codeLens",
        json!({ "textDocument": { "uri": uri } }),
    );
    assert_eq!(lens_title_at_line(&before, 0), "1 ссылка");
    assert_eq!(lens_title_at_line(&before, 3), "2 ссылок");

    client.notify(
        "workspace/didChangeConfiguration",
        json!({ "settings": { "ytl": { "language": "en" } } }),
    );
    client.wait_for_refresh_request();

    let after = client.request(
        "textDocument/codeLens",
        json!({ "textDocument": { "uri": uri } }),
    );
    assert_eq!(lens_title_at_line(&after, 0), "1 reference");
    assert_eq!(lens_title_at_line(&after, 3), "2 references");
    assert!(
        client.refresh_requests >= 1,
        "expected workspace/codeLens/refresh after language change"
    );
}

#[test]
fn inlay_hints_ignore_template_arguments_and_request_refresh() {
    let mut client = LspClient::start();
    let initialize = client.request(
        "initialize",
        json!({
            "processId": std::process::id(),
            "rootUri": null,
            "capabilities": {
                "workspace": {
                    "inlayHint": {
                        "refreshSupport": true
                    }
                }
            }
        }),
    );
    assert_eq!(initialize["capabilities"]["inlayHintProvider"], true);
    client.notify("initialized", json!({}));

    let uri = "file:///C:/Users/Computer/ytl/tests/inlay_hints.ytl";
    let text = concat!(
        "Template Router(\n",
        "    ip > ipv4,\n",
        "    regex > string,\n",
        "):\n",
        "    name x\n",
        "\n",
        "Cvs: Router(1.1.1.1, r'a,b')\n",
    );
    client.notify(
        "textDocument/didOpen",
        json!({
            "textDocument": {
                "uri": uri,
                "languageId": "ytl",
                "version": 1,
                "text": text
            }
        }),
    );

    let hints = client.request(
        "textDocument/inlayHint",
        json!({
            "textDocument": { "uri": uri },
            "range": {
                "start": { "line": 0, "character": 0 },
                "end": { "line": 20, "character": 0 }
            }
        }),
    );
    assert!(
        hints.is_null() || hints.as_array().is_some_and(|items| items.is_empty()),
        "template arguments must not produce inlay hints: {hints}"
    );

    client.notify(
        "workspace/didChangeConfiguration",
        json!({ "settings": { "ytl": { "inlayHints": { "mode": "on" } } } }),
    );
    client.wait_for_request("workspace/inlayHint/refresh");
}

#[test]
fn server_settings_control_inlay_hints_and_code_lens() {
    let mut client = LspClient::start();
    client.request(
        "initialize",
        json!({
            "processId": std::process::id(),
            "rootUri": null,
            "capabilities": {
                "workspace": {
                    "codeLens": { "refreshSupport": true },
                    "inlayHint": { "refreshSupport": true }
                }
            },
            "initializationOptions": {
                "language": "en",
                "inlayHints": { "mode": "on" },
                "codeLens": { "enabled": true }
            }
        }),
    );
    client.notify("initialized", json!({}));

    let uri = "file:///C:/Users/Computer/ytl/tests/settings.ytl";
    let text = concat!(
        "Template Router(\n",
        "    ip > ipv4,\n",
        "):\n",
        "    name x\n",
        "\n",
        "Cvs: Router(1.1.1.1)\n",
        "\n",
        "Items:\n",
        "    INT [1, 2]\n",
        "    +INT [3]\n",
    );
    client.notify(
        "textDocument/didOpen",
        json!({
            "textDocument": {
                "uri": uri,
                "languageId": "ytl",
                "version": 1,
                "text": text
            }
        }),
    );

    let hints_query = json!({
        "textDocument": { "uri": uri },
        "range": {
            "start": { "line": 0, "character": 0 },
            "end": { "line": 20, "character": 0 }
        }
    });
    let hints = client.request("textDocument/inlayHint", hints_query.clone());
    let hints = hints.as_array().expect("inlay hints array");
    assert_eq!(hints.len(), 1, "unexpected hints: {hints:?}");
    assert_eq!(hints[0]["label"], "+1 element");
    assert_eq!(hints[0]["position"]["line"], 8);

    let lenses = client.request(
        "textDocument/codeLens",
        json!({ "textDocument": { "uri": uri } }),
    );
    assert!(!lenses.as_array().expect("codeLens array").is_empty());

    client.notify(
        "workspace/didChangeConfiguration",
        json!({ "settings": { "ytl": { "inlayHints": { "mode": "off" } } } }),
    );
    client.wait_for_request("workspace/inlayHint/refresh");
    let hints = client.request("textDocument/inlayHint", hints_query.clone());
    assert!(
        hints.is_null() || hints.as_array().is_some_and(|items| items.is_empty()),
        "inlay hints must be disabled: {hints}"
    );

    client.notify(
        "workspace/didChangeConfiguration",
        json!({ "settings": { "ytl": { "inlayHints": { "mode": "on" } } } }),
    );
    client.wait_for_request("workspace/inlayHint/refresh");
    let hints = client.request("textDocument/inlayHint", hints_query);
    let hints = hints.as_array().expect("inlay hints array");
    assert_eq!(hints.len(), 1, "unexpected hints: {hints:?}");
    assert_eq!(hints[0]["label"], "+1 element");
    assert_eq!(hints[0]["position"]["line"], 8);

    client.notify(
        "workspace/didChangeConfiguration",
        json!({ "settings": { "ytl": { "codeLens": { "enabled": false } } } }),
    );
    client.wait_for_request("workspace/codeLens/refresh");
    let lenses = client.request(
        "textDocument/codeLens",
        json!({ "textDocument": { "uri": uri } }),
    );
    assert_eq!(lenses, json!([]));
}
