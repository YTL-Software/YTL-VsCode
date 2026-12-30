use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};

struct LspClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: i64,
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
            match message.get("id").and_then(Value::as_i64) {
                Some(server_id) if server_id == id => {
                    assert!(
                        message.get("error").is_none(),
                        "unexpected LSP error: {message}"
                    );
                    return message.get("result").cloned().unwrap_or(Value::Null);
                }
                Some(server_id) => {
                    self.send(&json!({
                        "jsonrpc": "2.0",
                        "id": server_id,
                        "result": Value::Null,
                    }));
                }
                None => {}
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
}

impl Drop for LspClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn format_with_lsp(text: &str) -> (Value, Vec<Value>) {
    let uri = "file:///tmp/formatting.ytl";
    let mut client = LspClient::start();
    let initialize = client.request(
        "initialize",
        json!({
            "processId": std::process::id(),
            "rootUri": null,
            "capabilities": {}
        }),
    );
    client.notify("initialized", json!({}));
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
    let result = client.request(
        "textDocument/formatting",
        json!({
            "textDocument": { "uri": uri },
            "options": { "tabSize": 4, "insertSpaces": true }
        }),
    );
    (
        initialize["capabilities"]["documentFormattingProvider"].clone(),
        result.as_array().cloned().unwrap_or_default(),
    )
}

#[test]
fn advertises_and_returns_full_document_formatting_edit() {
    let (capability, edits) = format_with_lsp("Server:\n  host \"dev\"\n");
    assert_eq!(capability, true);
    assert_eq!(edits.len(), 1);
    assert_eq!(edits[0]["range"]["start"], json!({"line": 0, "character": 0}));
    assert_eq!(edits[0]["range"]["end"], json!({"line": 2, "character": 0}));
    assert_eq!(edits[0]["newText"], "Server:\n    host \"dev\"\n");
}

#[test]
fn returns_no_edits_for_formatted_document() {
    let (capability, edits) = format_with_lsp("Server:\n    host \"dev\"\n");
    assert_eq!(capability, true);
    assert!(edits.is_empty());
}

#[test]
fn returns_no_edits_for_invalid_document() {
    let (_, edits) = format_with_lsp("Server:\n    motd \"unclosed\n");
    assert!(edits.is_empty());
}
