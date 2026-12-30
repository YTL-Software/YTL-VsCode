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

fn open_client(text: &str, uri: &str) -> (LspClient, Value) {
    let mut client = LspClient::start();
    let initialize = client.request(
        "initialize",
        json!({
            "processId": std::process::id(),
            "rootUri": null,
            "capabilities": {}
        }),
    );
    assert_eq!(initialize["capabilities"]["documentSymbolProvider"], true);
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
    let symbols = client.request(
        "textDocument/documentSymbol",
        json!({ "textDocument": { "uri": uri } }),
    );
    (client, symbols)
}

fn children(symbol: &Value) -> &[Value] {
    symbol
        .get("children")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn find_symbol<'a>(symbols: &'a [Value], name: &str) -> Option<&'a Value> {
    for symbol in symbols {
        if symbol["name"] == name {
            return Some(symbol);
        }
        if let Some(found) = find_symbol(children(symbol), name) {
            return Some(found);
        }
    }
    None
}

fn require_symbol<'a>(symbols: &'a [Value], name: &str) -> &'a Value {
    find_symbol(symbols, name).unwrap_or_else(|| panic!("missing symbol {name}: {symbols:?}"))
}

fn line_utf16_lengths(text: &str) -> Vec<usize> {
    let mut lengths = vec![0usize];
    for ch in text.chars() {
        if ch == '\n' {
            lengths.push(0);
        } else if ch != '\r' {
            *lengths.last_mut().unwrap() += ch.len_utf16();
        }
    }
    lengths
}

fn position_key(position: &Value) -> (u64, u64) {
    (
        position["line"].as_u64().expect("line"),
        position["character"].as_u64().expect("character"),
    )
}

fn check_position_bounds(position: &Value, lines: &[usize]) {
    let (line, character) = position_key(position);
    let line = line as usize;
    assert!(line < lines.len(), "line {line} out of document bounds");
    assert!(
        character as usize <= lines[line],
        "character {character} out of line {line} bounds (utf-16 length {})",
        lines[line]
    );
}

fn check_symbol_invariants(symbols: &[Value], lines: &[usize]) {
    for symbol in symbols {
        let range = &symbol["range"];
        let selection = &symbol["selectionRange"];

        for position in [
            &range["start"],
            &range["end"],
            &selection["start"],
            &selection["end"],
        ] {
            check_position_bounds(position, lines);
        }

        let start = position_key(&range["start"]);
        let end = position_key(&range["end"]);
        let selection_start = position_key(&selection["start"]);
        let selection_end = position_key(&selection["end"]);

        assert!(start <= end, "range start after end: {symbol}");
        assert!(
            selection_start <= selection_end,
            "selection range start after end: {symbol}"
        );
        assert!(
            start <= selection_start && selection_end <= end,
            "selection range must be inside range: {symbol}"
        );

        check_symbol_invariants(children(symbol), lines);
    }
}

fn collect_names(symbols: &[Value], names: &mut Vec<String>) {
    for symbol in symbols {
        names.push(symbol["name"].as_str().unwrap_or_default().to_string());
        collect_names(children(symbol), names);
    }
}

fn collect_kinds(symbols: &[Value], kinds: &mut Vec<i64>) {
    for symbol in symbols {
        kinds.push(symbol["kind"].as_i64().expect("symbol kind"));
        collect_kinds(children(symbol), kinds);
    }
}

fn check_group_invariants(group: &Value) {
    let kids = children(group);
    assert!(!kids.is_empty(), "group must not be empty: {group}");
    assert_eq!(group["selectionRange"], kids[0]["range"]);

    let min_start = kids
        .iter()
        .map(|child| position_key(&child["range"]["start"]))
        .min()
        .unwrap();
    let max_end = kids
        .iter()
        .map(|child| position_key(&child["range"]["end"]))
        .max()
        .unwrap();
    assert_eq!(position_key(&group["range"]["start"]), min_start);
    assert_eq!(position_key(&group["range"]["end"]), max_end);
}

#[test]
fn document_symbol_returns_grouped_utf16_hierarchy_and_ignores_string_contents() {
    let text = concat!(
        "Realm Россия:\n",
        "    Template Server(host > string):\n",
        "        ip > ipv4\n",
        "        Const max 64\n",
        "        Nested:\n",
        "            port > port\n",
        "    Строка:\n",
        "        value \"line1 \\\"quoted\\\" Template Fake(host > string)\n",
        "Realm Fake:\n",
        "    ip > ipv4\"\n",
        "Template Global(id > port):\n",
        "    name x\n",
        "Server:\n",
        "    host > string\n",
        "    Inner:\n",
        "        Const inner_max 1\n",
        "Const root_const 9\n",
        "top_field > string\n",
        "Template c(ip > ipv4):\n",
        "    host > string\n",
        "Node01: c(1.1.1.1)\n",
        "Node02: c(1.1.1.2)\n",
        "Solo: d(1.1.1.3)\n",
        "Plain:\n",
        "    mode x\n",
    );
    let uri = "file:///C:/Users/Computer/ytl/tests/document_symbol.ytl";
    let (_client, response) = open_client(text, uri);
    let symbols = response.as_array().expect("nested document symbols array");

    check_symbol_invariants(symbols, &line_utf16_lengths(text));

    let group_names: Vec<_> = symbols
        .iter()
        .map(|symbol| symbol["name"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(
        group_names,
        [
            "Templates",
            "Realms",
            "Objects",
            "Const",
            "Fields",
        ]
    );
    let group_kinds: Vec<_> = symbols
        .iter()
        .map(|symbol| symbol["kind"].as_i64().unwrap())
        .collect();
    assert_eq!(group_kinds, [5, 2, 10, 14, 8]);

    for group in symbols {
        check_group_invariants(group);
    }

    let templates = require_symbol(symbols, "Templates");
    let global = require_symbol(children(templates), "Template Global");
    assert_eq!(global["kind"], 23);
    assert_eq!(global["detail"], "(id > port)");
    assert_eq!(
        children(global)
            .iter()
            .map(|child| child["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["name"]
    );

    let realms = require_symbol(symbols, "Realms");
    let realm = require_symbol(children(realms), "Realm Россия");
    assert_eq!(realm["kind"], 3);
    assert_eq!(realm["range"]["start"]["line"], 0);
    assert_eq!(realm["selectionRange"]["start"]["line"], 0);
    assert_eq!(realm["selectionRange"]["start"]["character"], 0);
    assert_eq!(realm["selectionRange"]["end"]["character"], 12);

    let template = require_symbol(children(realm), "Template Server");
    assert_eq!(template["kind"], 23);
    assert_eq!(template["detail"], "(host > string)");
    assert_eq!(template["range"]["start"]["line"], 1);
    assert_eq!(template["selectionRange"]["start"]["line"], 1);
    assert!(template["range"]["end"]["line"].as_u64().unwrap() >= 5);

    assert_eq!(
        children(template)
            .iter()
            .map(|child| child["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["ip", "max", "Nested"]
    );
    let ip_field = require_symbol(children(template), "ip");
    assert_eq!(ip_field["kind"], 7);
    assert_eq!(ip_field["detail"], "ipv4");
    let constant = require_symbol(children(template), "max");
    assert_eq!(constant["kind"], 14);
    assert_eq!(constant["detail"], "64");
    let nested = require_symbol(children(template), "Nested");
    assert_eq!(nested["kind"], 22);
    let port = require_symbol(children(nested), "port");
    assert_eq!(port["kind"], 7);
    assert_eq!(port["detail"], "port");

    let cyrillic = require_symbol(children(realm), "Строка");
    assert_eq!(cyrillic["kind"], 22);
    assert_eq!(cyrillic["selectionRange"]["start"]["character"], 4);
    assert_eq!(cyrillic["selectionRange"]["end"]["character"], 10);
    let value = require_symbol(children(cyrillic), "value");
    assert_eq!(value["kind"], 7);
    assert!(value.get("detail").is_none());

    let objects = require_symbol(symbols, "Objects");
    assert_eq!(
        children(objects)
            .iter()
            .map(|child| child["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["Server", "c", "Solo", "Plain"]
    );
    assert_eq!(
        children(objects)
            .iter()
            .map(|child| child["kind"].as_i64().unwrap())
            .collect::<Vec<_>>(),
        [22, 23, 22, 22]
    );
    let server = require_symbol(children(objects), "Server");
    assert_eq!(server["kind"], 22);
    assert!(server.get("detail").is_none());
    let host = require_symbol(children(server), "host");
    assert_eq!(host["kind"], 7);
    assert_eq!(host["detail"], "string");
    let inner = require_symbol(children(server), "Inner");
    assert_eq!(inner["kind"], 22);
    let inner_max = require_symbol(children(inner), "inner_max");
    assert_eq!(inner_max["kind"], 14);

    let c_group = require_symbol(children(objects), "c");
    assert_eq!(c_group["kind"], 23);
    check_group_invariants(c_group);
    assert_eq!(
        children(c_group)
            .iter()
            .map(|child| child["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["Node01", "Node02"]
    );
    for node in children(c_group) {
        assert_eq!(node["kind"], 22);
        assert_eq!(node["detail"], "c");
    }

    let solo = require_symbol(children(objects), "Solo");
    assert_eq!(solo["kind"], 22);
    assert_eq!(solo["detail"], "d");

    let plain = require_symbol(children(objects), "Plain");
    assert_eq!(plain["kind"], 22);
    assert!(plain.get("detail").is_none());
    let mode = require_symbol(children(plain), "mode");
    assert_eq!(mode["kind"], 7);

    let const_group = require_symbol(symbols, "Const");
    let root_const = require_symbol(children(const_group), "root_const");
    assert_eq!(root_const["kind"], 14);
    assert_eq!(root_const["detail"], "9");

    let fields = require_symbol(symbols, "Fields");
    let top_field = require_symbol(children(fields), "top_field");
    assert_eq!(top_field["kind"], 7);
    assert_eq!(top_field["detail"], "string");

    let mut names = Vec::new();
    collect_names(symbols, &mut names);
    assert!(
        names.iter().all(|name| !name.contains("Fake")),
        "string literal contents leaked into symbols: {names:?}"
    );

    let mut kinds = Vec::new();
    collect_kinds(symbols, &mut kinds);
    assert!(kinds.contains(&22));
    assert!(kinds.contains(&7));
}

#[test]
fn document_symbol_survives_malformed_syntax_and_unclosed_quotes() {
    let text = concat!(
        "Broken:\n",
        "    Template Bad(host > string\n",
        "    value \"unterminated Template Fake(\n",
        "    ip > ipv4\n",
        "Realm:\n",
        "    Const\n",
    );
    let uri = "file:///C:/Users/Computer/ytl/tests/document_symbol_broken.ytl";
    let (mut client, response) = open_client(text, uri);
    let symbols = response.as_array().expect("nested document symbols array");

    check_symbol_invariants(symbols, &line_utf16_lengths(text));

    let again = client.request(
        "textDocument/documentSymbol",
        json!({ "textDocument": { "uri": uri } }),
    );
    assert!(again.is_array());
}
