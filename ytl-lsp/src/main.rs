mod code_action;
mod code_lens;
mod completion;
mod document_color;
mod document_symbol;
mod formatting;
mod hover;
mod inlay_hints;
#[cfg(test)]
mod panic_audit_tests;
mod project_graph;
mod references;
mod rename;
mod security_allow;
mod semantic_tokens;
mod signature_help;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::RwLock;
use tower_lsp_server::Client;
use tower_lsp_server::jsonrpc::Result;
use tower_lsp_server::ls_types::request::{CodeLensRefresh, InlayHintRefreshRequest};
use tower_lsp_server::ls_types::*;
use tower_lsp_server::{LspService, Server};

use ytl_core::{cst_parser, cst_validator, lexer, locales, syntax};

#[derive(Debug, serde::Deserialize)]
struct ProjectGraphParams {
    uri: String,
    #[serde(default)]
    language: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InlayHintsMode {
    On,
    Off,
    OffUnlessPressed,
    OnUnlessPressed,
}

impl InlayHintsMode {
    fn parse(value: &str) -> Option<Self> {
        match value {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            "offUnlessPressed" => Some(Self::OffUnlessPressed),
            "onUnlessPressed" => Some(Self::OnUnlessPressed),
            _ => None,
        }
    }

    fn shows_hints(self) -> bool {
        !matches!(self, Self::Off)
    }
}

fn parse_inlay_hints_mode(settings: &serde_json::Value) -> Option<InlayHintsMode> {
    let mode = settings
        .get("inlayHints")
        .and_then(|value| value.get("mode"))
        .or_else(|| settings.get("inlayHints.mode"))
        .and_then(|value| value.as_str())?;
    InlayHintsMode::parse(mode)
}

#[derive(Debug, Clone)]
struct DocumentState {
    text: String,
    cst: rowan::GreenNode,
}

#[derive(Debug)]
struct Backend {
    client: Client,
    documents: Arc<RwLock<HashMap<Uri, DocumentState>>>,
    root_path: Arc<RwLock<Option<PathBuf>>>,
    language: Arc<RwLock<String>>,
    security_allow_notified: Arc<RwLock<HashSet<String>>>,
    code_lens_refresh_support: Arc<AtomicBool>,
    inlay_hint_refresh_support: Arc<AtomicBool>,
    inlay_hints_mode: Arc<RwLock<InlayHintsMode>>,
    code_lens_enabled: Arc<AtomicBool>,
}

impl Backend {
    // Вспомогательная функция для вывода диагностики в Output
    async fn log_diagnostics(&self, uri: &Uri, diagnostics: &[Diagnostic]) {
        if diagnostics.is_empty() {
            return;
        }

        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };

        // Заголовок группы
        let header = locale
            .log_diagnostics_header
            .replacen("{}", &format!("{:?}", uri), 1);
        self.client.log_message(MessageType::LOG, header).await;

        for diag in diagnostics {
            let level = match diag.severity {
                Some(DiagnosticSeverity::ERROR) => "ERROR",
                Some(DiagnosticSeverity::WARNING) => "WARNING",
                Some(DiagnosticSeverity::INFORMATION) => "INFO",
                Some(DiagnosticSeverity::HINT) => "HINT",
                _ => "UNKNOWN",
            };

            // Берем только первую строку сообщения (заголовок)
            let msg = diag.message.lines().next().unwrap_or("");
            let log_msg = locale
                .log_line_format
                .replacen("{}", level, 1)
                .replacen("{}", &(diag.range.start.line + 1).to_string(), 1)
                .replacen("{}", msg, 1);

            // ВСЕГДА используем LOG, чтобы попасть в Output
            self.client.log_message(MessageType::LOG, log_msg).await;
        }
    }

    async fn notify_security_allows(&self, uri: &Uri, text: &str) {
        let allow_types = ytl_core::directives::valid_security_allows(text);
        if allow_types.is_empty() {
            return;
        }

        let uri_key = uri.as_str().to_string();
        let first_seen = {
            let mut notified = self.security_allow_notified.write().await;
            notified.insert(uri_key.clone())
        };
        if !first_seen {
            return;
        }

        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };

        // The warning explains the directive itself, so one notification per
        // document/session is enough no matter how many types are allowed.
        let allow_type = allow_types.first().cloned().unwrap_or_default();
        let params = security_allow::warning_params(&uri_key, &allow_type, &locale);
        self.client
            .send_notification::<security_allow::SecurityAllowWarning>(params)
            .await;
    }

    async fn revalidate_all_documents(&self) {
        let docs: Vec<(Uri, String, rowan::GreenNode)> = {
            let docs = self.documents.read().await;
            docs.iter()
                .map(|(uri, doc)| (uri.clone(), doc.text.clone(), doc.cst.clone()))
                .collect()
        };
        let root_path = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };
        for (uri, text, cst) in docs {
            let diagnostics = {
                let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(cst);
                cst_validator::validate(&syntax_node, &text, &uri, root_path.as_deref(), &locale)
            };
            self.log_diagnostics(&uri, &diagnostics).await;
            self.client
                .publish_diagnostics(uri, diagnostics, None)
                .await;
        }
    }

    async fn scan_workspace(&self, dir: PathBuf) {
        let client = self.client.clone();
        let root_path = dir.clone();
        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };

        tokio::task::spawn_blocking(move || {
            let mut paths = Vec::new();
            Self::collect_ytl_files(&dir, &mut paths);

            for path in paths {
                if let Ok(content) = std::fs::read_to_string(&path) {
                    let uri = Uri::from_file_path(&path)
                        .unwrap_or_else(|| "file:///unknown".parse().unwrap());

                    let tokens = lexer::tokenize(&content);
                    let cst = cst_parser::parse_to_cst(&tokens);
                    let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(cst);

                    let diagnostics = cst_validator::validate(
                        &syntax_node,
                        &content,
                        &uri,
                        Some(&root_path),
                        &locale,
                    );

                    let client_clone = client.clone();
                    let uri_clone = uri.clone();
                    let locale_clone = locale.clone();

                    tokio::spawn(async move {
                        if !diagnostics.is_empty() {
                            let header = locale_clone.log_diagnostics_header.replacen(
                                "{}",
                                &format!("{:?}", uri_clone),
                                1,
                            );
                            let _ = client_clone.log_message(MessageType::LOG, header).await;
                            for diag in &diagnostics {
                                let level = match diag.severity {
                                    Some(DiagnosticSeverity::ERROR) => "ERROR",
                                    Some(DiagnosticSeverity::WARNING) => "WARNING",
                                    _ => "INFO",
                                };
                                let msg = diag.message.lines().next().unwrap_or("");
                                let log_msg = locale_clone
                                    .log_line_format
                                    .replacen("{}", level, 1)
                                    .replacen("{}", &(diag.range.start.line + 1).to_string(), 1)
                                    .replacen("{}", msg, 1);
                                client_clone.log_message(MessageType::LOG, log_msg).await;
                            }
                        }
                        client_clone
                            .publish_diagnostics(uri_clone, diagnostics, None)
                            .await;
                    });
                }
            }
        })
        .await
        .ok();
    }

    async fn project_graph(
        &self,
        params: ProjectGraphParams,
    ) -> Result<project_graph::ProjectGraph> {
        let entry_path = params
            .uri
            .parse::<Uri>()
            .ok()
            .and_then(|uri| uri.to_file_path().map(|path| path.into_owned()))
            .or_else(|| {
                let path = PathBuf::from(&params.uri);
                if path.is_absolute() || path.exists() {
                    Some(path)
                } else {
                    None
                }
            })
            .ok_or_else(|| {
                tower_lsp_server::jsonrpc::Error::invalid_params("invalid project graph entry uri")
            })?;

        let root_path = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let locale = if let Some(language) = params.language.as_deref() {
            locales::load_locale(if language.eq_ignore_ascii_case("ru") {
                "ru"
            } else {
                "en"
            })
        } else {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };
        let open_documents = {
            let docs = self.documents.read().await;
            docs.iter()
                .filter_map(|(uri, doc)| {
                    let path = uri.to_file_path()?.into_owned();
                    Some(project_graph::OpenDocument {
                        path,
                        text: doc.text.clone(),
                        cst: doc.cst.clone(),
                    })
                })
                .collect::<Vec<_>>()
        };

        Ok(project_graph::collect_project_graph(
            &entry_path,
            root_path.as_deref(),
            &locale,
            &open_documents,
        ))
    }

    fn collect_ytl_files(dir: &Path, paths: &mut Vec<PathBuf>) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    Self::collect_ytl_files(&path, paths);
                } else if path.extension().map_or(false, |ext| ext == "ytl") {
                    paths.push(path);
                }
            }
        }
    }
}

impl Backend {
    async fn open_project_documents(&self, current_uri: &Uri) -> Vec<code_lens::ProjectDocument> {
        let documents = self.documents.read().await;
        documents
            .iter()
            .filter(|(uri, _)| *uri != current_uri)
            .map(|(uri, document)| code_lens::ProjectDocument {
                uri: uri.clone(),
                text: document.text.clone(),
                cst: rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(document.cst.clone()),
            })
            .collect()
    }
}

impl tower_lsp_server::LanguageServer for Backend {
    async fn initialize(&self, params: InitializeParams) -> Result<InitializeResult> {
        let mut root_path: Option<PathBuf> = None;

        if let Some(folders) = &params.workspace_folders {
            if let Some(first) = folders.first() {
                if let Some(path) = first.uri.to_file_path() {
                    root_path = Some(path.into_owned());
                }
            }
        } else {
            #[allow(deprecated)]
            if let Some(root_uri) = &params.root_uri {
                if let Some(path) = root_uri.to_file_path() {
                    root_path = Some(path.into_owned());
                }
            }
        }

        {
            let mut root = self.root_path.write().await;
            *root = root_path;
        }

        let mut lang = "en";
        let mut code_lens_enabled = true;
        let mut inlay_hints_mode = InlayHintsMode::On;
        if let Some(options) = &params.initialization_options {
            if let Some(lang_opt) = options
                .get("language")
                .and_then(|v| v.as_str())
                .or_else(|| options.get("ytl_language").and_then(|v| v.as_str()))
            {
                lang = lang_opt;
            }
            if let Some(enabled) = options
                .get("codeLens")
                .and_then(|value| value.get("enabled"))
                .and_then(|value| value.as_bool())
            {
                code_lens_enabled = enabled;
            }
            if let Some(mode) = parse_inlay_hints_mode(options) {
                inlay_hints_mode = mode;
            }
        }
        {
            let mut current_lang = self.language.write().await;
            *current_lang = lang.to_string();
        }
        *self.inlay_hints_mode.write().await = inlay_hints_mode;
        self.code_lens_enabled
            .store(code_lens_enabled, Ordering::Relaxed);

        let code_lens_refresh_support = params
            .capabilities
            .workspace
            .as_ref()
            .and_then(|workspace| workspace.code_lens.as_ref())
            .and_then(|code_lens| code_lens.refresh_support)
            .unwrap_or(false);
        self.code_lens_refresh_support
            .store(code_lens_refresh_support, Ordering::Relaxed);

        let inlay_hint_refresh_support = params
            .capabilities
            .workspace
            .as_ref()
            .and_then(|workspace| workspace.inlay_hint.as_ref())
            .and_then(|inlay_hint| inlay_hint.refresh_support)
            .unwrap_or(false);
        self.inlay_hint_refresh_support
            .store(inlay_hint_refresh_support, Ordering::Relaxed);

        Ok(InitializeResult {
            server_info: Some(ServerInfo {
                name: "YTL Language Server".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }),
            offset_encoding: None,
            capabilities: ServerCapabilities {
                text_document_sync: Some(TextDocumentSyncCapability::Options(
                    TextDocumentSyncOptions {
                        open_close: Some(true),
                        change: Some(TextDocumentSyncKind::FULL),
                        save: Some(TextDocumentSyncSaveOptions::SaveOptions(SaveOptions {
                            include_text: Some(true),
                        })),
                        ..Default::default()
                    },
                )),
                hover_provider: Some(HoverProviderCapability::Simple(true)),
                signature_help_provider: Some(SignatureHelpOptions {
                    trigger_characters: Some(vec!["(".to_string(), ",".to_string()]),
                    retrigger_characters: Some(
                        " ~\":-_'"
                            .chars()
                            .chain('0'..='9')
                            .chain('a'..='z')
                            .chain('A'..='Z')
                            .map(|c| c.to_string())
                            .collect(),
                    ),
                    ..Default::default()
                }),
                completion_provider: Some(CompletionOptions {
                    trigger_characters: Some(vec![
                        "{".to_string(),
                        ",".to_string(),
                        " ".to_string(),
                        "/".to_string(),
                        ":".to_string(),
                        "*".to_string(),
                        ".".to_string(),
                        ">".to_string(),
                        "#".to_string(),
                        "<".to_string(),
                        "(".to_string(),
                        "@".to_string(),
                    ]),
                    ..Default::default()
                }),
                definition_provider: Some(OneOf::Left(true)),
                references_provider: Some(OneOf::Left(true)),
                rename_provider: Some(OneOf::Right(RenameOptions {
                    prepare_provider: Some(true),
                    work_done_progress_options: Default::default(),
                })),
                document_symbol_provider: Some(OneOf::Left(true)),
                document_formatting_provider: Some(OneOf::Left(true)),
                color_provider: Some(ColorProviderCapability::Simple(true)),
                code_lens_provider: Some(CodeLensOptions {
                    resolve_provider: Some(false),
                }),
                code_action_provider: Some(CodeActionProviderCapability::Simple(true)),
                inlay_hint_provider: Some(OneOf::Left(true)),
                semantic_tokens_provider: Some(
                    SemanticTokensServerCapabilities::SemanticTokensOptions(
                        SemanticTokensOptions {
                            legend: semantic_tokens::get_legend(),
                            full: Some(SemanticTokensFullOptions::Bool(true)),
                            range: None,
                            ..Default::default()
                        },
                    ),
                ),
                ..ServerCapabilities::default()
            },
        })
    }

    async fn initialized(&self, _: InitializedParams) {
        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };

        // Выводим приветствие в Output
        let ready = locale.log_server_ready.replacen("{}", "0.4.3", 1);
        self.client.log_message(MessageType::LOG, ready).await;

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };

        if let Some(root) = root_path_opt {
            let scanning = locale
                .log_scanning_workspace
                .replacen("{}", &format!("{:?}", root), 1);
            self.client.log_message(MessageType::LOG, scanning).await;
            self.scan_workspace(root).await;
        }
    }

    async fn shutdown(&self) -> Result<()> {
        Ok(())
    }

    async fn semantic_tokens_full(
        &self,
        params: SemanticTokensParams,
    ) -> Result<Option<SemanticTokensResult>> {
        let uri = params.text_document.uri;

        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let Some(doc) = doc_opt else {
            return Ok(None);
        };

        let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst);
        let data = semantic_tokens::build_semantic_tokens(&doc.text, &syntax_node);

        Ok(Some(SemanticTokensResult::Tokens(SemanticTokens {
            result_id: None,
            data,
        })))
    }

    async fn document_symbol(
        &self,
        params: DocumentSymbolParams,
    ) -> Result<Option<DocumentSymbolResponse>> {
        let uri = params.text_document.uri;

        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let Some(doc) = doc_opt else {
            return Ok(None);
        };

        let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst);
        let symbols = document_symbol::build_document_symbols(&syntax_node, &doc.text);

        Ok(Some(DocumentSymbolResponse::Nested(symbols)))
    }

    async fn formatting(
        &self,
        params: DocumentFormattingParams,
    ) -> Result<Option<Vec<TextEdit>>> {
        let uri = params.text_document.uri;
        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let Some(doc) = doc_opt else {
            return Ok(None);
        };

        Ok(Some(
            formatting::format_document(&doc.text)
                .into_iter()
                .collect(),
        ))
    }

    async fn document_color(&self, params: DocumentColorParams) -> Result<Vec<ColorInformation>> {
        let uri = params.text_document.uri;

        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let Some(doc) = doc_opt else {
            return Ok(Vec::new());
        };

        Ok(document_color::get_document_colors(&doc.text))
    }

    async fn color_presentation(
        &self,
        params: ColorPresentationParams,
    ) -> Result<Vec<ColorPresentation>> {
        Ok(document_color::get_color_presentations(&params))
    }

    async fn did_change_configuration(&self, params: DidChangeConfigurationParams) {
        let ytl_settings = params.settings.get("ytl");
        let language = ytl_settings
            .and_then(|value| value.get("language"))
            .and_then(|value| value.as_str())
            .or_else(|| {
                params
                    .settings
                    .get("ytl_language")
                    .and_then(|value| value.as_str())
            })
            .map(str::to_string);
        let code_lens_enabled = ytl_settings
            .and_then(|value| value.get("codeLens"))
            .and_then(|value| value.get("enabled"))
            .and_then(|value| value.as_bool());
        let inlay_hints_mode = ytl_settings.and_then(parse_inlay_hints_mode);

        if let Some(language) = language {
            *self.language.write().await = language;
        }
        if let Some(enabled) = code_lens_enabled {
            self.code_lens_enabled.store(enabled, Ordering::Relaxed);
        }
        if let Some(mode) = inlay_hints_mode {
            *self.inlay_hints_mode.write().await = mode;
        }

        if self.code_lens_refresh_support.load(Ordering::Relaxed) {
            let _ = self.client.send_request::<CodeLensRefresh>(()).await;
        }
        if self.inlay_hint_refresh_support.load(Ordering::Relaxed) {
            let _ = self
                .client
                .send_request::<InlayHintRefreshRequest>(())
                .await;
        }

        self.revalidate_all_documents().await;
    }

    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let uri = params.text_document.uri;
        let text = params.text_document.text;

        let tokens = lexer::tokenize(&text);
        let cst = cst_parser::parse_to_cst(&tokens);

        {
            let mut docs = self.documents.write().await;
            docs.insert(
                uri.clone(),
                DocumentState {
                    text: text.clone(),
                    cst: cst.clone(),
                },
            );
        }

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };

        let diagnostics = {
            let docs = self.documents.read().await;
            if let Some(doc) = docs.get(&uri) {
                let syntax_node =
                    rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst.clone());
                cst_validator::validate(
                    &syntax_node,
                    &doc.text,
                    &uri,
                    root_path_opt.as_deref(),
                    &locale,
                )
            } else {
                Vec::new()
            }
        };

        self.log_diagnostics(&uri, &diagnostics).await;
        self.notify_security_allows(&uri, &text).await;
        self.client
            .publish_diagnostics(uri, diagnostics, None)
            .await;
    }

    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        if let Some(change) = params.content_changes.last() {
            let uri = params.text_document.uri;
            let text = change.text.clone();

            let tokens = lexer::tokenize(&text);
            let cst = cst_parser::parse_to_cst(&tokens);

            {
                let mut docs = self.documents.write().await;
                docs.insert(
                    uri.clone(),
                    DocumentState {
                        text: text.clone(),
                        cst: cst.clone(),
                    },
                );
            }

            let root_path_opt = {
                let root = self.root_path.read().await;
                root.clone()
            };
            let locale = {
                let lang = self.language.read().await;
                locales::load_locale(&lang)
            };

            let diagnostics = {
                let docs = self.documents.read().await;
                if let Some(doc) = docs.get(&uri) {
                    let syntax_node =
                        rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst.clone());
                    cst_validator::validate(
                        &syntax_node,
                        &doc.text,
                        &uri,
                        root_path_opt.as_deref(),
                        &locale,
                    )
                } else {
                    Vec::new()
                }
            };

            self.log_diagnostics(&uri, &diagnostics).await;
            self.notify_security_allows(&uri, &text).await;
            self.client
                .publish_diagnostics(uri, diagnostics, None)
                .await;
        }
    }

    async fn hover(&self, params: HoverParams) -> Result<Option<Hover>> {
        let uri = params.text_document_position_params.text_document.uri;
        let position = params.text_document_position_params.position;

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let root_path_ref = root_path_opt.as_deref();

        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let language = {
            let lang = self.language.read().await;
            lang.clone()
        };
        let locale = locales::load_locale(&language);

        if let Some(doc) = doc_opt {
            let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst.clone());
            if let Some(hover) = hover::get_hover(
                &syntax_node,
                position,
                &uri,
                root_path_ref,
                &locale,
                &language,
            ) {
                return Ok(Some(hover));
            }
        }
        Ok(None)
    }

    async fn completion(&self, params: CompletionParams) -> Result<Option<CompletionResponse>> {
        let uri = params.text_document_position.text_document.uri;
        let position = params.text_document_position.position;

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let root_path_ref = root_path_opt.as_deref();

        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };

        if let Some(doc) = doc_opt {
            let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst.clone());
            let items = completion::get_completions(
                &syntax_node,
                position,
                &doc.text,
                &uri,
                root_path_ref,
                &locale,
            );
            if !items.is_empty() {
                return Ok(Some(CompletionResponse::Array(items)));
            }
        }
        Ok(None)
    }

    async fn signature_help(&self, params: SignatureHelpParams) -> Result<Option<SignatureHelp>> {
        let uri = params.text_document_position_params.text_document.uri;
        let position = params.text_document_position_params.position;

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let root_path_ref = root_path_opt.as_deref();

        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };

        if let Some(doc) = doc_opt {
            let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst);
            return Ok(signature_help::get_signature_help_with_includes(
                &syntax_node,
                &doc.text,
                position,
                &uri,
                root_path_ref,
                &locale,
            ));
        }

        Ok(None)
    }

    async fn code_lens(&self, params: CodeLensParams) -> Result<Option<Vec<CodeLens>>> {
        if !self.code_lens_enabled.load(Ordering::Relaxed) {
            return Ok(Some(Vec::new()));
        }
        let uri = params.text_document.uri;
        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };
        let Some(doc) = doc_opt else {
            return Ok(None);
        };

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let language = {
            let lang = self.language.read().await;
            lang.clone()
        };
        let open_documents = self.open_project_documents(&uri).await;
        let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst);
        let lenses = code_lens::get_code_lenses(
            &syntax_node,
            &doc.text,
            &uri,
            &open_documents,
            root_path_opt.as_deref(),
            &language,
        );
        Ok(Some(lenses))
    }

    async fn references(&self, params: ReferenceParams) -> Result<Option<Vec<Location>>> {
        let uri = params.text_document_position.text_document.uri;
        let position = params.text_document_position.position;
        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };
        let Some(doc) = doc_opt else {
            return Ok(None);
        };

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let open_documents = self.open_project_documents(&uri).await;
        let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst);
        let locations = code_lens::template_references_at(
            &syntax_node,
            &doc.text,
            &uri,
            position,
            &open_documents,
            root_path_opt.as_deref(),
            params.context.include_declaration,
        );
        Ok(locations)
    }

    async fn prepare_rename(
        &self,
        params: TextDocumentPositionParams,
    ) -> Result<Option<PrepareRenameResponse>> {
        let uri = params.text_document.uri;
        let position = params.position;
        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };
        let Some(doc) = doc_opt else {
            return Ok(None);
        };

        let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst);
        Ok(rename::prepare_rename(&syntax_node, &doc.text, position)
            .map(PrepareRenameResponse::Range))
    }

    async fn rename(&self, params: RenameParams) -> Result<Option<WorkspaceEdit>> {
        let uri = params.text_document_position.text_document.uri;
        let position = params.text_document_position.position;
        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };
        let Some(doc) = doc_opt else {
            return Ok(None);
        };

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };
        let open_documents = self.open_project_documents(&uri).await;
        let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst);

        match rename::rename(
            &syntax_node,
            &doc.text,
            &uri,
            position,
            &params.new_name,
            &open_documents,
            root_path_opt.as_deref(),
            &locale,
        ) {
            Ok(edit) => Ok(Some(edit)),
            Err(message) => Err(tower_lsp_server::jsonrpc::Error::invalid_params(message)),
        }
    }

    async fn goto_definition(
        &self,
        params: GotoDefinitionParams,
    ) -> Result<Option<GotoDefinitionResponse>> {
        let uri = params.text_document_position_params.text_document.uri;
        let position = params.text_document_position_params.position;

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };

        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let Some(doc) = doc_opt else {
            return Ok(None);
        };

        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };

        let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst);
        let index = references::ReferenceIndex::build(
            &syntax_node,
            &doc.text,
            &uri,
            root_path_opt.as_deref(),
            &locale,
        );

        if let Some(offset) = hover::position_to_offset(&syntax_node, position) {
            let templates = ytl_core::templates::collect_templates(&syntax_node);
            if let Some(call) = ytl_core::templates::find_calls(&syntax_node)
                .into_iter()
                .find(|call| {
                    call.call_name_range.contains(offset) || call.block_name_range.contains(offset)
                })
            {
                if let Some(info) = templates
                    .get(&call.template_name)
                    .and_then(|items| items.first())
                {
                    let range = Range {
                        start: cst_validator::offset_to_position(
                            &doc.text,
                            info.name_range.start(),
                        ),
                        end: cst_validator::offset_to_position(&doc.text, info.name_range.end()),
                    };

                    return Ok(Some(GotoDefinitionResponse::Scalar(Location {
                        uri: uri.clone(),
                        range,
                    })));
                }
            }
        }

        let Some(hit) = index.reference_at(&syntax_node, &doc.text, position) else {
            return Ok(None);
        };

        let Ok(resolved) = index.resolve(&hit.parsed) else {
            return Ok(None);
        };

        Ok(Some(GotoDefinitionResponse::Scalar(
            references::declaration_location(&resolved.target),
        )))
    }

    async fn code_action(&self, params: CodeActionParams) -> Result<Option<CodeActionResponse>> {
        let uri = params.text_document.uri;

        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let locale = {
            let lang = self.language.read().await;
            locales::load_locale(&lang)
        };

        if let Some(doc) = doc_opt {
            let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst.clone());
            let actions = code_action::get_code_actions(
                &syntax_node,
                &doc.text,
                &uri,
                params.range.start,
                &locale,
            );
            if !actions.is_empty() {
                return Ok(Some(actions));
            }
        }
        Ok(None)
    }

    async fn inlay_hint(&self, params: InlayHintParams) -> Result<Option<Vec<InlayHint>>> {
        if !self.inlay_hints_mode.read().await.shows_hints() {
            return Ok(None);
        }

        let uri = params.text_document.uri;

        let root_path_opt = {
            let root = self.root_path.read().await;
            root.clone()
        };
        let root_path_ref = root_path_opt.as_deref();

        let doc_opt = {
            let docs = self.documents.read().await;
            docs.get(&uri).cloned()
        };

        let language = {
            let lang = self.language.read().await;
            lang.clone()
        };
        let locale = locales::load_locale(&language);

        if let Some(doc) = doc_opt {
            let open_documents = self.open_project_documents(&uri).await;
            let syntax_node = rowan::SyntaxNode::<syntax::YtlLanguage>::new_root(doc.cst);
            let hints = inlay_hints::get_inlay_hints_in_project(
                &syntax_node,
                &doc.text,
                params.range,
                &uri,
                root_path_ref,
                &locale,
                &language,
                &open_documents,
            );
            if !hints.is_empty() {
                return Ok(Some(hints));
            }
        }
        Ok(None)
    }
}

#[tokio::main]
async fn main() {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();

    let (service, socket) = LspService::build(|client| Backend {
        client,
        documents: Arc::new(RwLock::new(HashMap::new())),
        root_path: Arc::new(RwLock::new(None)),
        language: Arc::new(RwLock::new("en".to_string())),
        security_allow_notified: Arc::new(RwLock::new(HashSet::new())),
        code_lens_refresh_support: Arc::new(AtomicBool::new(false)),
        inlay_hint_refresh_support: Arc::new(AtomicBool::new(false)),
        inlay_hints_mode: Arc::new(RwLock::new(InlayHintsMode::On)),
        code_lens_enabled: Arc::new(AtomicBool::new(true)),
    })
    .custom_method("ytl/projectGraph", Backend::project_graph)
    .finish();
    Server::new(stdin, stdout, socket).serve(service).await;
}
