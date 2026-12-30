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

fn document_colors(text: &str) -> Vec<Value> {
    let uri = "file:///tmp/document_color.ytl";
    let mut client = LspClient::start();
    client.request(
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
        "textDocument/documentColor",
        json!({ "textDocument": { "uri": uri } }),
    );
    result.as_array().cloned().unwrap_or_default()
}

#[test]
fn document_color_returns_color_for_complete_and_incomplete_hex_values() {
    for text in [
        "c #BB1F1F",
        "c #FF00",
        "c #F00",
        "c #F00F",
        "c #FF0000",
        "c #FF0000FF",
        "c #F",
    ] {
        let colors = document_colors(text);
        assert_eq!(colors.len(), 1, "expected one color for {text}: {colors:?}");
        let color = colors[0].get("color").expect("color object");
        for channel in ["red", "green", "blue", "alpha"] {
            let value = color.get(channel).and_then(Value::as_f64).expect(channel);
            assert!((0.0..=1.0).contains(&value), "{channel}={value}");
        }
    }
}

#[test]
fn document_color_ignores_regular_comment() {
    assert!(document_colors("c 123 # comment").is_empty());
    assert!(document_colors("# standalone comment").is_empty());
    assert!(document_colors("#allow<security.ipv4.metadata>").is_empty());
}
