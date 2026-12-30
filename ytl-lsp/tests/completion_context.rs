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

fn completion_labels(text: &str, line: u32, character: u32) -> Vec<String> {
    let uri = "file:///tmp/completion_context.ytl";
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
        "textDocument/completion",
        json!({
            "textDocument": { "uri": uri },
            "position": { "line": line, "character": character }
        }),
    );
    let items = result
        .as_array()
        .or_else(|| result.get("items").and_then(Value::as_array))
        .cloned()
        .unwrap_or_default();
    items
        .iter()
        .filter_map(|item| item.get("label").and_then(Value::as_str))
        .map(str::to_string)
        .collect()
}

fn assert_has(labels: &[String], expected: &str) {
    assert!(
        labels.iter().any(|label| label == expected),
        "missing {expected:?} in {labels:?}"
    );
}

fn assert_lacks(labels: &[String], unexpected: &str) {
    assert!(
        !labels.iter().any(|label| label == unexpected),
        "unexpected {unexpected:?} in {labels:?}"
    );
}

const TEMPLATE_DOC: &str = "Template c(ip > ipv4):\n    host > string\n\nTemplate sd(name > string):\n    name > string\n\nBlock:\n    field > string\n\nC:";

#[test]
fn after_colon_offers_only_declared_templates() {
    let line = TEMPLATE_DOC.lines().count() as u32 - 1;
    for (text, character) in [
        (TEMPLATE_DOC.to_string(), 2),
        (format!("{TEMPLATE_DOC} "), 3),
    ] {
        let mut labels = completion_labels(&text, line, character);
        labels.sort();
        assert_eq!(labels, vec!["c".to_string(), "sd".to_string()]);

        for builtin in [
            "bool",
            "int",
            "float",
            "ipv4",
            "ipv6",
            "cidr",
            "mac",
            "port",
            "ipv4.port",
            "ipv6.port",
            "cidr.port",
        ] {
            assert_lacks(&labels, builtin);
        }
        for keyword in ["Include", "Const", "Realm"] {
            assert_lacks(&labels, keyword);
        }
    }
}

#[test]
fn type_completion_after_arrow_offers_composite_port_types() {
    for text in ["Template c(ip > ):", "Template c(ip > )"] {
        let labels = completion_labels(text, 0, 16);

        for expected in ["ipv4.port", "ipv6.port", "cidr.port", "port"] {
            assert_has(&labels, expected);
        }
    }
}

#[test]
fn root_line_start_offers_root_keywords() {
    let labels = completion_labels(TEMPLATE_DOC, 8, 0);

    assert_has(&labels, "Include");
    assert_has(&labels, "Template");
    assert_lacks(&labels, "Realm");
}

#[test]
fn inside_block_line_start_offers_realm() {
    let text = "Block:\n    ";
    let labels = completion_labels(text, 1, 4);

    assert_has(&labels, "Realm");
    assert_lacks(&labels, "Include");
}

#[test]
fn variable_declaration_offers_const_but_mid_line_does_not() {
    let declaration_labels = completion_labels("Block:\n    port", 1, 8);
    assert_has(&declaration_labels, "Const");

    let mid_line_labels = completion_labels("Block:\n    port > ipv4", 1, 15);
    assert_lacks(&mid_line_labels, "Const");
}

#[test]
fn string_literals_and_multiline_strings_do_not_trigger_context_keywords() {
    let inside_normal = completion_labels("C: \"Include Realm\"", 0, 6);
    assert!(
        inside_normal.is_empty(),
        "expected no completions inside string, got {inside_normal:?}"
    );

    let inside_triple = completion_labels(
        "Template c(ip > ipv4):\n    host > string\n\nC: \"\"\"\nInclude Realm\n\"\"\"",
        4,
        7,
    );
    assert!(
        inside_triple.is_empty(),
        "expected no completions inside multiline string, got {inside_triple:?}"
    );

    let after_triple = completion_labels(
        "Template c(ip > ipv4):\n    host > string\n\nC: \"\"\"\nInclude Realm\n\"\"\"\n",
        6,
        0,
    );
    assert_has(&after_triple, "Include");
    assert_has(&after_triple, "Template");
}
