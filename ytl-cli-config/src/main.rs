use clap::{CommandFactory, Parser, Subcommand, ValueEnum, ValueHint};
use clap_complete::Shell;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use ytl_core::cli_security::{
    CliFindingSeverity, CliSecurityFinding, validate_compile_security,
};
use ytl_core::cst_parser::parse_to_cst;
use ytl_core::cst_validator::offset_to_position;
use ytl_core::export::json::to_json_string;
use ytl_core::export::yaml::to_yaml_string;
use ytl_core::formatter::{FormatOptions, format_source_with_options};
use ytl_core::lexer::tokenize;
use ytl_core::locales::load_locale;
use ytl_core::resolver::{ResolveError, resolve_with_base_dir, resolve_with_realms};
use ytl_core::security_docs::{
    SECURITY_RULE_DOCS, format_category_markdown, format_rule_markdown, security_rule_doc,
};
use ytl_core::syntax::SyntaxNode;

#[derive(Parser)]
#[command(name = "ytl", version, about = "YTL command line tools")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Json,
    Yaml,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CheckFormat {
    Text,
    Json,
}

impl OutputFormat {
    fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Yaml => "yaml",
        }
    }
}

#[derive(Subcommand)]
enum Command {
    #[command(alias = "build")]
    Compile {
        #[arg(value_hint = ValueHint::FilePath)]
        input: PathBuf,
        #[arg(long)]
        realm: Option<String>,
        #[arg(
            long,
            conflicts_with_all = ["realm", "output", "stdout"],
            help = "Compile the base document and every Realm into separate files"
        )]
        all_realms: bool,
        #[arg(long, conflicts_with = "minify")]
        pretty: bool,
        #[arg(long, visible_alias = "compact", conflicts_with = "pretty")]
        minify: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        to: OutputFormat,
        #[arg(
            short,
            long,
            value_hint = ValueHint::FilePath,
            conflicts_with = "stdout"
        )]
        output: Option<PathBuf>,
        #[arg(long, conflicts_with = "output")]
        stdout: bool,
        #[arg(long, help = "Disable security checks during compilation")]
        no_security: bool,
    },
    #[command(about = "Validate a YTL document without writing output")]
    Check {
        #[arg(value_hint = ValueHint::FilePath)]
        input: PathBuf,
        #[arg(long)]
        realm: Option<String>,
        #[arg(long, value_enum, default_value_t = CheckFormat::Text)]
        format: CheckFormat,
        #[arg(long, help = "Suppress the success line in text mode")]
        quiet: bool,
        #[arg(long, help = "Disable security checks during validation")]
        no_security: bool,
    },
    #[command(
        visible_alias = "fmt",
        about = "Format a YTL document"
    )]
    Format {
        #[arg(value_hint = ValueHint::FilePath)]
        input: PathBuf,
        #[arg(long, conflicts_with = "check", help = "Rewrite the input file in place")]
        write: bool,
        #[arg(long, conflicts_with = "write", help = "Fail if the input is not formatted")]
        check: bool,
        #[arg(long, default_value_t = 4, value_name = "SPACES")]
        indent: usize,
    },
    #[command(about = "Print a shell completion script to stdout")]
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
    #[command(about = "Explain a security rule or category")]
    Explain {
        #[arg(value_name = "RULE")]
        target: String,
    },
}

fn completion_command() -> clap::Command {
    let mut command = Cli::command();
    command.build();
    strip_completion_aliases(&mut command);
    command
}

fn strip_completion_aliases(command: &mut clap::Command) {
    let owned = std::mem::take(command);
    *command = owned.mut_args(|arg| {
        if arg.get_long().is_some() {
            arg.short(None)
                .short_alias(None)
                .visible_alias(None::<&str>)
        } else {
            arg
        }
    });
    for subcommand in command.get_subcommands_mut() {
        strip_completion_aliases(subcommand);
    }
}

fn write_completions(shell: Shell, writer: &mut dyn Write) {
    let mut command = completion_command();
    let bin_name = command.get_name().to_string();
    if !matches!(shell, Shell::PowerShell) {
        clap_complete::generate(shell, &mut command, bin_name, writer);
        return;
    }
    let mut generated = Vec::new();
    clap_complete::generate(shell, &mut command, bin_name, &mut generated);
    let script = String::from_utf8_lossy(&generated);
    let fixed = fix_powershell_command_detection(&script);
    let enhanced = add_powershell_file_completion(&fixed);
    let _ = writer.write_all(enhanced.as_bytes());
}

fn fix_powershell_command_detection(script: &str) -> String {
    let start_marker = "    $command = @(";
    let end_marker = "    }) -join ';'";
    let Some(start) = script.find(start_marker) else {
        return script.to_string();
    };
    let Some(relative_end) = script[start..].find(end_marker) else {
        return script.to_string();
    };
    let end = start + relative_end + end_marker.len();
    let replacement = r#"    $command = @(
        'ytl'
        for ($i = 1; $i -lt $commandElements.Count; $i++) {
            $element = $commandElements[$i]
            if ($element -isnot [StringConstantExpressionAst] -or
                $element.StringConstantType -ne [StringConstantType]::BareWord -or
                $element.Value.StartsWith('-') -or
                $element.Value -eq $wordToComplete) {
                break
            }
            if ($i -eq 1) {
                if ($element.Value -eq 'build') {
                    'compile'
                } elseif ($element.Value -eq 'fmt') {
                    'format'
                } elseif ($element.Value -in @('compile', 'check', 'format', 'completions', 'explain', 'help')) {
                    $element.Value
                } else {
                    break
                }
            } elseif ($i -eq 2 -and $commandElements[1].Value -eq 'help' -and $element.Value -in @('compile', 'check', 'format', 'completions', 'explain', 'help')) {
                $element.Value
            } else {
                break
            }
        }
    ) -join ';'"#;
    let mut result = String::with_capacity(script.len() + replacement.len());
    result.push_str(&script[..start]);
    result.push_str(replacement);
    result.push_str(&script[end..]);
    result
}

fn add_powershell_file_completion(script: &str) -> String {
    let marker = "    $completions.Where";
    let injection = r#"    if ($command -eq 'ytl;compile' -or $command -eq 'ytl;build' -or $command -eq 'ytl;check' -or $command -eq 'ytl;format' -or $command -eq 'ytl;fmt') {
        $elements = @($commandElements)
        if ($wordToComplete -ne '' -and $elements.Count -ge 2 -and $elements[$elements.Count - 1].Extent.Text -eq $wordToComplete) {
            $elements = @($elements[0..($elements.Count - 2)])
        }
        $previousToken = ''
        if ($elements.Count -ge 1) {
            $previousToken = $elements[$elements.Count - 1].Extent.Text
        }
        if ($previousToken -eq '--to') {
            @('json', 'yaml') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                [CompletionResult]::new($_, $_, [CompletionResultType]::ParameterValue, $_)
            }
            return
        }
        if ($previousToken -eq '--format') {
            @('text', 'json') | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
                [CompletionResult]::new($_, $_, [CompletionResultType]::ParameterValue, $_)
            }
            return
        }
        if ($previousToken -eq '--realm' -or $previousToken -eq '--indent') {
            return
        }
        $inputSeen = $false
        $expectValue = $false
        for ($i = 2; $i -lt $elements.Count; $i++) {
            $text = $elements[$i].Extent.Text
            if ($expectValue) {
                $expectValue = $false
                continue
            }
            if ($text -in @('--realm', '--to', '--format', '-o', '--output', '--indent')) {
                $expectValue = $true
                continue
            }
            if ($text -like '-*') {
                continue
            }
            $inputSeen = $true
        }
        $outputContext = $previousToken -in @('-o', '--output')
        if ($wordToComplete -notlike '-*' -and ($outputContext -or -not $inputSeen)) {
            $isOutput = $outputContext
            $endsWithSeparator = $wordToComplete.EndsWith('\') -or $wordToComplete.EndsWith('/')
            if ([string]::IsNullOrEmpty($wordToComplete)) {
                $searchPath = '*'
                $displayPrefix = ''
            } elseif ($endsWithSeparator) {
                $searchPath = Join-Path $wordToComplete '*'
                $displayPrefix = $wordToComplete
            } else {
                $parent = Split-Path -Parent $wordToComplete
                $leaf = Split-Path -Leaf $wordToComplete
                if ([string]::IsNullOrEmpty($parent)) {
                    $searchPath = "$leaf*"
                    $displayPrefix = ''
                } else {
                    $searchPath = Join-Path $parent "$leaf*"
                    $displayPrefix = $parent.TrimEnd([char[]]@('\', '/')) + [System.IO.Path]::DirectorySeparatorChar
                }
            }
            @(Get-ChildItem -Path $searchPath -ErrorAction SilentlyContinue | Where-Object {
                $_.PSIsContainer -or $isOutput -or $_.Extension -ieq '.ytl'
            } | ForEach-Object {
                $completionText = $displayPrefix + $_.Name
                if ($_.PSIsContainer) {
                    $completionText += [System.IO.Path]::DirectorySeparatorChar
                }
                [CompletionResult]::new($completionText, $completionText, [CompletionResultType]::ProviderItem, $completionText)
            }) | Sort-Object -Property ListItemText
            return
        }
    }

"#;
    if let Some(index) = script.find(marker) {
        let mut enhanced = String::with_capacity(script.len() + injection.len());
        enhanced.push_str(&script[..index]);
        enhanced.push_str(injection);
        enhanced.push_str(&script[index..]);
        enhanced
    } else {
        script.to_string()
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Compile {
            input,
            realm,
            all_realms,
            pretty: _,
            minify,
            to,
            output,
            stdout,
            no_security,
        } => {
            let pretty = !minify;
            let result = if all_realms {
                compile_all_realms(&input, pretty, to, no_security)
            } else {
                compile(
                    &input,
                    realm.as_deref(),
                    pretty,
                    to,
                    output.as_deref(),
                    stdout,
                    no_security,
                )
            };
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(message) => {
                    eprintln!("{message}");
                    ExitCode::FAILURE
                }
            }
        }
        Command::Check {
            input,
            realm,
            format,
            quiet,
            no_security,
        } => match check_file(&input, realm.as_deref(), no_security) {
            Ok(outcome) => {
                let rendered = match format {
                    CheckFormat::Text => render_check_text(&input, &outcome, quiet),
                    CheckFormat::Json => render_check_json(&input, &outcome),
                };
                if !rendered.is_empty() {
                    print!("{rendered}");
                }
                if outcome.blocking() {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::from(2)
            }
        },
        Command::Format {
            input,
            write,
            check,
            indent,
        } => match format_file(&input, write, check, indent) {
            Ok(Some(output)) => {
                print!("{output}");
                ExitCode::SUCCESS
            }
            Ok(None) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        },
        Command::Completions { shell } => {
            let mut stdout = io::stdout().lock();
            write_completions(shell, &mut stdout);
            ExitCode::SUCCESS
        }
        Command::Explain { target } => match explain_target(&target) {
            Ok(text) => {
                println!("{text}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CheckSeverity {
    Error,
    SecurityWarning,
    SecurityInfo,
}

impl CheckSeverity {
    fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::SecurityWarning => "security_warning",
            Self::SecurityInfo => "security_info",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::SecurityWarning => "security warning",
            Self::SecurityInfo => "security info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckFinding {
    path: PathBuf,
    line: Option<u32>,
    column: Option<u32>,
    severity: CheckSeverity,
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CheckOutcome {
    findings: Vec<CheckFinding>,
}

impl CheckOutcome {
    fn blocking(&self) -> bool {
        !self.findings.is_empty()
    }

    fn blocking_count(&self) -> usize {
        self.findings.len()
    }
}

fn check_file(
    input: &Path,
    realm: Option<&str>,
    no_security: bool,
) -> Result<CheckOutcome, String> {
    let text = fs::read_to_string(input)
        .map_err(|error| format!("{}: cannot read input: {error}", input.display()))?;
    let tokens = tokenize(&text);
    let cst = SyntaxNode::new_root(parse_to_cst(&tokens));
    let base_dir = input.parent().unwrap_or_else(|| Path::new("."));
    let mut findings = Vec::new();
    match resolve_with_base_dir(&cst, realm, base_dir) {
        Ok(_) => {
            let security = validate_compile_security(input, !no_security, &load_locale("en"));
            if !no_security {
                for finding in &security.blocking {
                    findings.push(check_security_finding(finding));
                }
            }
        }
        Err(errors) => {
            for error in errors {
                let (line, column) = match error.range {
                    Some(range) => {
                        let position = offset_to_position(&text, range.start());
                        (Some(position.line + 1), Some(position.character + 1))
                    }
                    None => (None, None),
                };
                findings.push(CheckFinding {
                    path: input.to_path_buf(),
                    line,
                    column,
                    severity: CheckSeverity::Error,
                    message: error.message,
                });
            }
        }
    }
    Ok(CheckOutcome { findings })
}

fn check_security_finding(finding: &CliSecurityFinding) -> CheckFinding {
    let severity = if finding.severity == CliFindingSeverity::Info {
        CheckSeverity::SecurityInfo
    } else {
        CheckSeverity::SecurityWarning
    };
    CheckFinding {
        path: finding.path.clone(),
        line: Some(finding.line),
        column: Some(finding.column),
        severity,
        message: strip_cli_message_prefixes(&finding.message).to_string(),
    }
}

fn render_check_finding(finding: &CheckFinding) -> String {
    match (finding.line, finding.column) {
        (Some(line), Some(column)) => format!(
            "{}:{}:{}: YTL: {}: {}",
            finding.path.display(),
            line,
            column,
            finding.severity.label(),
            finding.message
        ),
        _ => format!("{}: {}", finding.path.display(), finding.message),
    }
}

fn render_check_text(input: &Path, outcome: &CheckOutcome, quiet: bool) -> String {
    let mut lines: Vec<String> = outcome.findings.iter().map(render_check_finding).collect();
    if !outcome.blocking() && !quiet {
        lines.push(format!("Checked {}: ok", input.display()));
    }
    if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    }
}

fn render_check_json(input: &Path, outcome: &CheckOutcome) -> String {
    let findings: Vec<serde_json::Value> = outcome
        .findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "path": finding.path.display().to_string(),
                "line": finding.line,
                "column": finding.column,
                "severity": finding.severity.as_str(),
                "message": finding.message,
            })
        })
        .collect();
    let report = serde_json::json!({
        "input": input.display().to_string(),
        "ok": !outcome.blocking(),
        "errors": outcome.blocking_count(),
        "warnings": 0,
        "findings": findings,
    });
    format!("{}\n", serde_json::to_string_pretty(&report).unwrap())
}

fn explain_target(target: &str) -> Result<String, String> {
    let normalized = target
        .trim()
        .strip_prefix("security.")
        .unwrap_or(target.trim())
        .trim();
    if normalized == "*" {
        return Ok(SECURITY_RULE_DOCS
            .iter()
            .map(|doc| format_rule_markdown(doc, "en"))
            .collect::<Vec<_>>()
            .join("\n\n"));
    }
    let mut parts = normalized.split('.');
    let category = parts.next().unwrap_or("").to_ascii_lowercase();
    let rule = parts.next().map(str::to_ascii_lowercase);
    if category.is_empty() || parts.next().is_some() {
        return Err(format!(
            "unknown security rule `{target}` (expected security.category.rule or security.category)"
        ));
    }
    match rule.as_deref() {
        None | Some("all") => format_category_markdown(&category, "en")
            .ok_or_else(|| format!("unknown security category `{target}`")),
        Some(rule) => security_rule_doc(&category, rule)
            .map(|doc| format_rule_markdown(doc, "en"))
            .ok_or_else(|| format!("unknown security rule `{target}`")),
    }
}

fn default_output_path(input: &Path, format: OutputFormat, realm: Option<&str>) -> PathBuf {
    let Some(realm) = realm else {
        return input.with_extension(format.extension());
    };
    let stem = input
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or("output");
    input.with_file_name(format!(
        "{stem}_{}.{}",
        realm.to_lowercase(),
        format.extension()
    ))
}

fn format_file(
    input: &Path,
    write: bool,
    check: bool,
    indent_width: usize,
) -> Result<Option<String>, String> {
    let text = fs::read_to_string(input)
        .map_err(|error| format!("{}: cannot read input: {error}", input.display()))?;
    let formatted = format_source_with_options(
        &text,
        FormatOptions {
            indent_width,
        },
    )
    .map_err(|error| {
        format!(
            "{}:{}:{}: {}",
            input.display(),
            error.line,
            1,
            error.message
        )
    })?;

    if check {
        if formatted == text {
            return Ok(None);
        }
        return Err(format!("{}: needs formatting", input.display()));
    }

    if write {
        if formatted != text {
            fs::write(input, formatted).map_err(|error| {
                format!("{}: cannot write formatted output: {error}", input.display())
            })?;
            return Ok(Some(format!("Formatted {}\n", input.display())));
        }
        return Ok(None);
    }

    Ok(Some(formatted))
}

fn compile(
    input: &Path,
    realm: Option<&str>,
    pretty: bool,
    to: OutputFormat,
    output: Option<&Path>,
    stdout: bool,
    no_security: bool,
) -> Result<(), String> {
    if matches!(to, OutputFormat::Yaml) && !pretty {
        return Err("YAML output does not support --minify/--compact".to_string());
    }
    let text = fs::read_to_string(input)
        .map_err(|error| format!("{}: cannot read input: {error}", input.display()))?;
    let tokens = tokenize(&text);
    let cst = SyntaxNode::new_root(parse_to_cst(&tokens));
    let base_dir = input.parent().unwrap_or_else(|| Path::new("."));
    let document = resolve_with_base_dir(&cst, realm, base_dir)
        .map_err(|errors| format_resolve_errors(input, &text, errors))?;
    validate_compile_output(input, no_security)?;
    let rendered = render_compiled_document(input, &document, to, pretty)?;
    if stdout {
        println!("{rendered}");
        return Ok(());
    }
    let output_path = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_output_path(input, to, realm));
    write_compiled_output(input, &output_path, &rendered)
}

fn compile_all_realms(
    input: &Path,
    pretty: bool,
    to: OutputFormat,
    no_security: bool,
) -> Result<(), String> {
    if matches!(to, OutputFormat::Yaml) && !pretty {
        return Err("YAML output does not support --minify/--compact".to_string());
    }
    let text = fs::read_to_string(input)
        .map_err(|error| format!("{}: cannot read input: {error}", input.display()))?;
    let tokens = tokenize(&text);
    let cst = SyntaxNode::new_root(parse_to_cst(&tokens));
    let base_dir = input.parent().unwrap_or_else(|| Path::new("."));
    let (base_document, realms) = resolve_with_realms(&cst, None, base_dir)
        .map_err(|errors| format_resolve_errors(input, &text, errors))?;
    if realms.is_empty() {
        return Err(format!(
            "no realms found in {}\n{}: not compiled due to errors",
            input.display(),
            input.display()
        ));
    }
    let mut documents = Vec::with_capacity(realms.len() + 1);
    documents.push((None, base_document));
    for realm in realms {
        let document = resolve_with_base_dir(&cst, Some(&realm), base_dir)
            .map_err(|errors| format_resolve_errors(input, &text, errors))?;
        documents.push((Some(realm), document));
    }
    validate_compile_output(input, no_security)?;
    let mut artifacts = Vec::with_capacity(documents.len());
    for (realm, document) in documents {
        let rendered = render_compiled_document(input, &document, to, pretty)?;
        let output_path = default_output_path(input, to, realm.as_deref());
        artifacts.push((output_path, rendered));
    }
    for (output_path, rendered) in artifacts {
        write_compiled_output(input, &output_path, &rendered)?;
    }
    Ok(())
}

fn format_resolve_errors(input: &Path, text: &str, errors: Vec<ResolveError>) -> String {
    let mut rendered = Vec::new();
    for error in errors {
        if let Some(range) = error.range {
            let position = offset_to_position(text, range.start());
            rendered.push(format!(
                "{}:{}:{}: {}",
                input.display(),
                position.line + 1,
                position.character + 1,
                error.message
            ));
        } else {
            rendered.push(format!("{}: {}", input.display(), error.message));
        }
    }
    rendered.push(format!("{}: not compiled due to errors", input.display()));
    rendered.join("\n")
}

fn validate_compile_output(input: &Path, no_security: bool) -> Result<(), String> {
    let security = validate_compile_security(input, !no_security, &load_locale("en"));
    if no_security || security.blocking.is_empty() {
        return Ok(());
    }
    let mut rendered = Vec::with_capacity(security.blocking.len() + 1);
    for finding in &security.blocking {
        rendered.push(render_cli_finding(finding, true));
    }
    rendered.push(format!(
        "{}: not compiled due to security issues (use --no-security to override)",
        input.display()
    ));
    Err(rendered.join("\n"))
}

fn render_compiled_document(
    input: &Path,
    document: &ytl_core::model::ResolvedDocument,
    to: OutputFormat,
    pretty: bool,
) -> Result<String, String> {
    match to {
        OutputFormat::Json => Ok(to_json_string(document, pretty)),
        OutputFormat::Yaml => to_yaml_string(document)
            .map_err(|error| format!("{}: cannot serialize YAML: {error}", input.display())),
    }
}

fn write_compiled_output(input: &Path, output_path: &Path, rendered: &str) -> Result<(), String> {
    fs::write(output_path, rendered)
        .map_err(|error| format!("{}: cannot write output: {error}", output_path.display()))?;
    println!("Compiled {} -> {}", input.display(), output_path.display());
    Ok(())
}

fn render_cli_finding(finding: &CliSecurityFinding, security_label: bool) -> String {
    let label = match (finding.severity, security_label) {
        (CliFindingSeverity::Info, true) => "security info",
        (CliFindingSeverity::Warning, true) => "security warning",
        (_, false) => "warning",
    };
    format!(
        "{}:{}:{}: YTL: {}: {}",
        finding.path.display(),
        finding.line,
        finding.column,
        label,
        strip_cli_message_prefixes(&finding.message)
    )
}

fn strip_cli_message_prefixes(message: &str) -> &str {
    let mut text = message;
    loop {
        if let Some(rest) = text
            .strip_prefix("YTL: ")
            .or_else(|| text.strip_prefix("Security: "))
        {
            text = rest;
        } else {
            return text;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("ytl-cli-{label}-{}-{unique}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn writes_pretty_json_next_to_input_by_default() {
        let dir = temp_dir("default-output");
        let input = dir.join("greeting.ytl");
        fs::write(
            &input,
            "Greeting:\n    message \"Hello\"\n    enabled @true\n",
        )
        .unwrap();

        compile(&input, None, true, OutputFormat::Json, None, false, false).unwrap();

        let output_path = dir.join("greeting.json");
        assert!(output_path.exists());
        let rendered = fs::read_to_string(&output_path).unwrap();
        assert!(rendered.contains('\n'));
        assert!(rendered.contains("\"message\": \"Hello\""));
        assert!(rendered.contains("\"enabled\": true"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stdout_mode_does_not_create_output_file() {
        let dir = temp_dir("stdout");
        let input = dir.join("greeting.ytl");
        fs::write(&input, "Greeting:\n    message \"Hello\"\n").unwrap();

        compile(&input, None, true, OutputFormat::Json, None, true, false).unwrap();

        assert!(!dir.join("greeting.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn writes_yaml_next_to_input_by_default_with_realm() {
        let dir = temp_dir("yaml-default");
        let input = dir.join("greeting.ytl");
        fs::write(
            &input,
            concat!(
                "Greeting:\n",
                "    message \"Hello\"\n",
                "    enabled @true\n",
                "    Realm \"prod\":\n",
                "        message \"Prod\"\n",
            ),
        )
        .unwrap();

        compile(&input, Some("prod"), true, OutputFormat::Yaml, None, false, false).unwrap();

        let output_path = dir.join("greeting_prod.yaml");
        assert!(output_path.exists());
        assert!(!dir.join("greeting.yaml").exists());
        let rendered = fs::read_to_string(&output_path).unwrap();
        assert!(rendered.contains("Greeting:"));
        assert!(rendered.contains("message: Prod"));
        assert!(rendered.contains("enabled: true"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn yaml_stdout_does_not_create_output_file() {
        let dir = temp_dir("yaml-stdout");
        let input = dir.join("greeting.ytl");
        fs::write(&input, "Greeting:\n    message \"Hello\"\n").unwrap();

        compile(&input, None, true, OutputFormat::Yaml, None, true, false).unwrap();

        assert!(!dir.join("greeting.yaml").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn yaml_minify_returns_clear_error() {
        let error = compile(
            Path::new("greeting.ytl"),
            None,
            false,
            OutputFormat::Yaml,
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(error.contains("YAML"));
        assert!(error.contains("--minify"));
        assert!(error.contains("--compact"));
    }

    #[test]
    fn parses_to_yaml_flag() {
        let format = match Cli::try_parse_from(["ytl", "compile", "greeting.ytl", "--to", "yaml"])
            .unwrap()
            .command
        {
            Command::Compile { to, .. } => to,
            _ => panic!("expected compile command"),
        };
        assert_eq!(format, OutputFormat::Yaml);
    }

    #[test]
    fn parses_stdout_minify_and_compact_flags() {
        let minify = match Cli::try_parse_from(["ytl", "compile", "greeting.ytl", "--minify"])
            .unwrap()
            .command
        {
            Command::Compile {
                minify,
                stdout,
                output,
                ..
            } => (minify, stdout, output),
            _ => panic!("expected compile command"),
        };
        assert!(minify.0);
        assert!(!minify.1);
        assert!(minify.2.is_none());

        let compact =
            match Cli::try_parse_from(["ytl", "compile", "greeting.ytl", "--stdout", "--compact"])
                .unwrap()
                .command
            {
                Command::Compile { minify, stdout, .. } => (minify, stdout),
                _ => panic!("expected compile command"),
            };
        assert!(compact.0);
        assert!(compact.1);
    }

    #[test]
    fn parses_completions_for_supported_shells() {
        for shell in ["powershell", "bash", "zsh", "fish", "elvish"] {
            let cli = Cli::try_parse_from(["ytl", "completions", shell]).unwrap();
            assert!(matches!(cli.command, Command::Completions { .. }));
        }
    }

    #[test]
    fn generates_powershell_completions() {
        let mut output = Vec::new();
        write_completions(Shell::PowerShell, &mut output);
        let script = String::from_utf8(output).unwrap();
        assert!(script.contains("Register-ArgumentCompleter"));
        assert!(script.contains("Get-ChildItem"));
        assert!(script.contains("ytl"));
        assert!(script.contains("[CompletionResult]::new('--help'"));
        assert!(script.contains("[CompletionResult]::new('--version'"));
        assert!(script.contains("[CompletionResult]::new('--output'"));
        assert!(!script.contains("[CompletionResult]::new('-h'"));
        assert!(!script.contains("[CompletionResult]::new('-V'"));
        assert!(!script.contains("[CompletionResult]::new('-o'"));
        assert!(!script.contains("[CompletionResult]::new('--compact'"));
        assert!(script.contains("if ($previousToken -eq '--to')"));
        assert!(script.contains("@('json', 'yaml')"));
        assert!(script.contains("if ($previousToken -eq '--format')"));
        assert!(script.contains("@('text', 'json')"));
        assert!(script.contains("$element.Value -eq 'build'"));
        assert!(script.contains("$element.Value -eq 'fmt'"));
        assert!(script.contains("$command -eq 'ytl;check'"));
        assert!(script.contains("$command -eq 'ytl;format'"));
        assert!(script.contains("'--indent'"));
        assert!(script.contains("[CompletionResult]::new('--no-security'"));
        assert!(script.contains("[CompletionResult]::new('--quiet'"));
    }

    #[test]
    fn completion_command_keeps_only_canonical_long_flags() {
        let command = completion_command();
        let compile = command.find_subcommand("compile").unwrap();
        for name in [
            "realm",
            "all-realms",
            "to",
            "output",
            "pretty",
            "minify",
            "stdout",
            "no-security",
            "help",
        ] {
            let argument = compile
                .get_arguments()
                .find(|argument| argument.get_long() == Some(name))
                .unwrap();
            assert!(argument.get_short().is_none());
            assert!(argument.get_short_and_visible_aliases().is_none());
            assert_eq!(argument.get_long_and_visible_aliases().unwrap(), vec![name]);
        }
    }

    #[test]
    fn generates_bash_completions_without_short_aliases() {
        let mut output = Vec::new();
        write_completions(Shell::Bash, &mut output);
        let script = String::from_utf8(output).unwrap();
        assert!(script.contains(
            "opts=\"--help --version compile check format fmt completions explain help\""
        ));
        assert!(script.contains(
            "opts=\"--realm --all-realms --pretty --minify --to --output --stdout --no-security --help\""
        ));
        assert!(script.contains("opts=\"--write --check --indent --help\""));
        assert!(script.contains("opts=\"--realm --format --quiet --no-security --help\""));
        assert!(!script.contains("opts=\"-h"));
        assert!(!script.contains("opts=\"-V"));
        assert!(!script.contains("opts=\"-o"));
    }

    #[test]
    fn cli_findings_use_single_ytl_prefix_and_severity_label() {
        let security = CliSecurityFinding {
            path: PathBuf::from("config.ytl"),
            line: 5,
            column: 10,
            severity: CliFindingSeverity::Warning,
            message: "Security: Unspecified Address (0.0.0.0)\nRisk: exposed".to_string(),
        };
        assert_eq!(
            render_cli_finding(&security, true),
            "config.ytl:5:10: YTL: security warning: Unspecified Address (0.0.0.0)\nRisk: exposed"
        );

        let info = CliSecurityFinding {
            path: PathBuf::from("config.ytl"),
            line: 6,
            column: 10,
            severity: CliFindingSeverity::Info,
            message: "YTL: Security: Documentation Test Network".to_string(),
        };
        assert_eq!(
            render_cli_finding(&info, true),
            "config.ytl:6:10: YTL: security info: Documentation Test Network"
        );
    }

    #[test]
    fn parses_no_security_flag() {
        let no_security = match Cli::try_parse_from([
            "ytl",
            "compile",
            "greeting.ytl",
            "--no-security",
        ])
        .unwrap()
        .command
        {
            Command::Compile { no_security, .. } => no_security,
            _ => panic!("expected compile command"),
        };
        assert!(no_security);
    }

    #[test]
    fn compile_blocks_security_findings_and_omits_output() {
        let dir = temp_dir("security-block");
        let input = dir.join("server.ytl");
        fs::write(&input, "Server:\n    meta > ipv4 169.254.169.254\n").unwrap();

        let error =
            compile(&input, None, true, OutputFormat::Json, None, false, false).unwrap_err();
        assert!(error.contains("security warning"), "{error}");
        assert!(error.contains("Cloud Metadata"), "{error}");
        assert!(error.contains("not compiled due to security issues"), "{error}");
        assert!(error.ends_with("(use --no-security to override)"), "{error}");
        assert!(!dir.join("server.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_errors_report_not_compiled_summary() {
        let dir = temp_dir("compile-errors");
        let input = dir.join("server.ytl");
        fs::write(&input, "Server:\n    value *Missing.field\n").unwrap();

        let error =
            compile(&input, None, true, OutputFormat::Json, None, false, false).unwrap_err();
        assert!(error.contains("Missing"), "{error}");
        assert!(error.ends_with(": not compiled due to errors"), "{error}");
        assert!(!error.contains("not compiled due to security issues"), "{error}");
        assert!(!dir.join("server.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_realm_array_mutations_overlay_and_empty_removal_writes_nothing() {
        let dir = temp_dir("realm-array-mutations");
        let input = dir.join("Boss.ytl");
        fs::write(
            &input,
            concat!(
                "Boss:\n",
                "    INT [1, 24, 366, 54]\n",
                "    FLOAT [23.21, 324.2, 11.1]\n",
                "    Realm \"Hard\":\n",
                "        +INT [3, 2, 14]\n",
                "        -FLOAT [11.1, 23.21]\n",
            ),
        )
        .unwrap();

        compile(
            &input,
            Some("Hard"),
            true,
            OutputFormat::Json,
            None,
            false,
            false,
        )
        .unwrap();
        let artifact = fs::read_to_string(dir.join("Boss_hard.json")).unwrap();
        let rendered: serde_json::Value = serde_json::from_str(&artifact).unwrap();
        assert_eq!(
            rendered["Boss"]["INT"],
            serde_json::json!([1, 24, 366, 54, 3, 2, 14])
        );
        assert_eq!(rendered["Boss"]["FLOAT"], serde_json::json!([324.2]));

        let bad = dir.join("Bad.ytl");
        fs::write(
            &bad,
            concat!(
                "Boss:\n",
                "    FLOAT [23.21, 324.2, 11.1]\n",
                "    Realm \"Hard\":\n",
                "        -FLOAT [23.21, 324.2, 11.1]\n",
            ),
        )
        .unwrap();
        let error = compile(
            &bad,
            Some("Hard"),
            true,
            OutputFormat::Json,
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(error.contains("leave the array empty"), "{error}");
        assert!(error.ends_with(": not compiled due to errors"), "{error}");
        assert!(!dir.join("Bad_hard.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn parses_all_realms_flag() {
        let all_realms = match Cli::try_parse_from([
            "ytl",
            "compile",
            "greeting.ytl",
            "--all-realms",
        ])
        .unwrap()
        .command
        {
            Command::Compile { all_realms, .. } => all_realms,
            _ => panic!("expected compile command"),
        };
        assert!(all_realms);
    }

    #[test]
    fn compile_realm_writes_lowercase_suffixed_artifacts_without_overwriting_base() {
        let dir = temp_dir("realm-output");
        let input = dir.join("Convert_5_test.ytl");
        fs::write(
            &input,
            concat!(
                "Map:\n",
                "    name \"base\"\n",
                "    Realm \"Esay\":\n",
                "        name \"easy\"\n",
                "    Realm \"Hard\":\n",
                "        name \"hard\"\n",
            ),
        )
        .unwrap();
        let base_path = dir.join("Convert_5_test.json");
        let original_base = "{\"sentinel\":true}";
        fs::write(&base_path, original_base).unwrap();

        compile(
            &input,
            Some("Esay"),
            true,
            OutputFormat::Json,
            None,
            false,
            false,
        )
        .unwrap();
        let easy_path = dir.join("Convert_5_test_esay.json");
        assert!(easy_path.exists());
        assert!(!dir.join("Convert_5_test_hard.json").exists());
        assert_eq!(fs::read_to_string(&base_path).unwrap(), original_base);
        let easy = fs::read_to_string(&easy_path).unwrap();
        assert!(easy.contains("\"name\": \"easy\""), "{easy}");

        compile(
            &input,
            Some("Hard"),
            true,
            OutputFormat::Json,
            None,
            false,
            false,
        )
        .unwrap();
        let hard_path = dir.join("Convert_5_test_hard.json");
        assert!(hard_path.exists());
        assert_eq!(fs::read_to_string(&base_path).unwrap(), original_base);
        let hard = fs::read_to_string(&hard_path).unwrap();
        assert!(hard.contains("\"name\": \"hard\""), "{hard}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_all_realms_writes_base_and_every_realm_artifact() {
        let dir = temp_dir("all-realms");
        let input = dir.join("Convert_5_test.ytl");
        fs::write(
            &input,
            concat!(
                "Map:\n",
                "    name \"base\"\n",
                "    Realm \"Esay\":\n",
                "        name \"easy\"\n",
                "    Realm \"Hard\":\n",
                "        name \"hard\"\n",
            ),
        )
        .unwrap();

        compile_all_realms(&input, true, OutputFormat::Json, false).unwrap();

        let base = fs::read_to_string(dir.join("Convert_5_test.json")).unwrap();
        let easy = fs::read_to_string(dir.join("Convert_5_test_esay.json")).unwrap();
        let hard = fs::read_to_string(dir.join("Convert_5_test_hard.json")).unwrap();
        assert!(base.contains("\"name\": \"base\""), "{base}");
        assert!(easy.contains("\"name\": \"easy\""), "{easy}");
        assert!(hard.contains("\"name\": \"hard\""), "{hard}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_all_realms_without_realms_errors_and_writes_nothing() {
        let dir = temp_dir("all-realms-empty");
        let input = dir.join("NoRealm.ytl");
        fs::write(&input, "Map:\n    name \"base\"\n").unwrap();

        let error = compile_all_realms(&input, true, OutputFormat::Json, false).unwrap_err();

        assert!(error.contains("no realms found in"), "{error}");
        assert!(error.contains("NoRealm.ytl"), "{error}");
        assert!(error.ends_with(": not compiled due to errors"), "{error}");
        assert!(!dir.join("NoRealm.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_unknown_realm_errors_and_preserves_existing_output() {
        let dir = temp_dir("unknown-realm");
        let input = dir.join("Convert_5_test.ytl");
        fs::write(
            &input,
            concat!(
                "Map:\n",
                "    Realm \"Easy\":\n",
                "        mode \"easy\"\n",
                "    Realm \"Hard\":\n",
                "        mode \"hard\"\n",
            ),
        )
        .unwrap();
        let output_path = dir.join("Convert_5_test.json");
        let original_output = "{\"sentinel\":true}";
        fs::write(&output_path, original_output).unwrap();

        let error = compile(
            &input,
            Some("vsvsvs"),
            true,
            OutputFormat::Json,
            None,
            false,
            false,
        )
        .unwrap_err();
        assert!(error.contains("unknown realm 'vsvsvs'"), "{error}");
        assert!(error.ends_with(": not compiled due to errors"), "{error}");
        assert_eq!(
            fs::read_to_string(&output_path).unwrap(),
            original_output
        );
        assert!(!dir.join("Convert_5_test_vsvsvs.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn check_unknown_realm_reports_error() {
        let dir = temp_dir("check-unknown-realm");
        let input = dir.join("test.ytl");
        fs::write(
            &input,
            "Map:\n    Realm \"Easy\":\n        mode \"easy\"\n",
        )
        .unwrap();

        let outcome = check_file(&input, Some("vsvsvs"), true).unwrap();
        assert!(outcome.blocking());
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].severity, CheckSeverity::Error);
        assert!(
            outcome.findings[0]
                .message
                .contains("unknown realm 'vsvsvs'"),
            "{:#?}",
            outcome.findings
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_security_block_applies_to_dependencies_before_stdout() {
        let dir = temp_dir("security-dependency");
        let main = dir.join("main.ytl");
        fs::write(
            &main,
            "Include \"parts/part.ytl\"\n\nServer:\n    value 1\n",
        )
        .unwrap();
        let part = dir.join("parts").join("part.ytl");
        fs::create_dir_all(part.parent().unwrap()).unwrap();
        fs::write(&part, "Part:\n    redis > port 6379\n").unwrap();

        let error =
            compile(&main, None, true, OutputFormat::Json, None, true, false).unwrap_err();
        assert!(error.contains("part.ytl"), "{error}");
        assert!(error.contains("security warning"), "{error}");
        assert!(error.contains("Sensitive Management or Database Port"), "{error}");
        assert!(error.contains("not compiled due to security issues"), "{error}");
        assert!(!dir.join("main.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_no_security_bypasses_findings_but_preserves_placeholder() {
        let dir = temp_dir("security-disabled");
        let input = dir.join("server.ytl");
        fs::write(
            &input,
            "Server:\n    meta > ipv4 169.254.169.254\n    host $HOST\n",
        )
        .unwrap();
        fs::write(dir.join(".env"), "HOST=secret-from-dotenv\n").unwrap();

        let error =
            compile(&input, None, true, OutputFormat::Json, None, false, false).unwrap_err();
        assert!(error.contains("security warning"), "{error}");
        assert!(error.contains("Cloud Metadata"), "{error}");
        assert!(!dir.join("server.json").exists());

        compile(&input, None, true, OutputFormat::Json, None, false, true).unwrap();

        let rendered = fs::read_to_string(dir.join("server.json")).unwrap();
        assert!(rendered.contains("\"host\": \"$HOST\""));
        assert!(!rendered.contains("secret-from-dotenv"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_placeholder_ignores_env_and_does_not_warn() {
        let dir = temp_dir("placeholder-compile");
        let input = dir.join("server.ytl");
        fs::write(&input, "Server:\n    host > ipv4 $HOST\n").unwrap();
        fs::write(dir.join(".env"), "HOST=127.0.0.1\n").unwrap();

        compile(&input, None, true, OutputFormat::Json, None, false, false).unwrap();

        let rendered = fs::read_to_string(dir.join("server.json")).unwrap();
        assert!(rendered.contains("\"host\": \"$HOST\""));
        assert!(!rendered.contains("127.0.0.1"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_exports_multiline_template_calls_with_arguments_on_following_lines() {
        let layouts = [
            "Template Sword(Damage > range, Crit_chance > percentage, Crit_damage > percentage, Rarity > string, Ability > bool, Stackable > bool):\n    minmax_damage Damage\n    crit_chance Crit_chance\n    crit_damage Crit_damage\n    rarity Rarity\n    ability Ability\n    stackable Stackable\n\nIronSword: Sword\n    (100~125,\n    30%, 45%,\n    \"Common\",\n    @true,\n    @true\n    )\n",
            "Template Sword(Damage > range, Crit_chance > percentage, Crit_damage > percentage, Rarity > string, Ability > bool, Stackable > bool):\n    minmax_damage Damage\n    crit_chance Crit_chance\n    crit_damage Crit_damage\n    rarity Rarity\n    ability Ability\n    stackable Stackable\n\nIronSword: Sword\n    (100~125, 30%, 45%,\n    \"Common\", @true,\n    @true\n    )\n",
        ];

        for (index, text) in layouts.iter().enumerate() {
            let dir = temp_dir(&format!("multiline-template-{index}"));
            let input = dir.join("sword.ytl");
            fs::write(&input, text).unwrap();

            compile(&input, None, true, OutputFormat::Json, None, false, false).unwrap();
            let rendered = fs::read_to_string(dir.join("sword.json")).unwrap();
            assert!(rendered.contains("\"minmax_damage\""), "{rendered}");
            assert!(rendered.contains("\"min\": 100.0"), "{rendered}");
            assert!(rendered.contains("\"max\": 125.0"), "{rendered}");
            assert!(rendered.contains("\"crit_chance\": 30.0"), "{rendered}");
            assert!(rendered.contains("\"crit_damage\": 45.0"), "{rendered}");
            assert!(rendered.contains("\"rarity\": \"Common\""), "{rendered}");
            assert!(rendered.contains("\"ability\": true"), "{rendered}");
            assert!(rendered.contains("\"stackable\": true"), "{rendered}");
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn compile_allows_suppressed_security_findings() {
        let dir = temp_dir("security-allow");
        let input = dir.join("server.ytl");
        fs::write(
            &input,
            "#allow<security.ipv4.metadata>\nServer:\n    meta > ipv4 169.254.169.254\n",
        )
        .unwrap();

        compile(&input, None, true, OutputFormat::Json, None, false, false).unwrap();
        assert!(dir.join("server.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn parses_format_and_fmt_alias() {
        for command_name in ["format", "fmt"] {
            let cli = Cli::try_parse_from(["ytl", command_name, "greeting.ytl", "--write"])
                .unwrap();
            match cli.command {
                Command::Format {
                    input,
                    write,
                    check,
                    indent,
                } => {
                    assert_eq!(input, PathBuf::from("greeting.ytl"));
                    assert!(write);
                    assert!(!check);
                    assert_eq!(indent, 4);
                }
                _ => panic!("expected format command"),
            }
        }
    }

    #[test]
    fn format_prints_to_stdout_without_modifying_file_by_default() {
        let dir = temp_dir("format-stdout");
        let input = dir.join("greeting.ytl");
        let original = "Greeting:\n  message \"Hello\"\n";
        fs::write(&input, original).unwrap();

        let output = format_file(&input, false, false, 4).unwrap().unwrap();

        assert_eq!(output, "Greeting:\n    message \"Hello\"\n");
        assert_eq!(fs::read_to_string(&input).unwrap(), original);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn format_write_rewrites_only_when_needed() {
        let dir = temp_dir("format-write");
        let input = dir.join("greeting.ytl");
        fs::write(&input, "Greeting:\n  message \"Hello\"\n").unwrap();

        let output = format_file(&input, true, false, 4).unwrap().unwrap();
        assert!(output.starts_with("Formatted "));
        assert_eq!(
            fs::read_to_string(&input).unwrap(),
            "Greeting:\n    message \"Hello\"\n"
        );
        assert!(format_file(&input, true, false, 4).unwrap().is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn format_check_fails_on_unformatted_and_passes_formatted() {
        let dir = temp_dir("format-check");
        let input = dir.join("greeting.ytl");
        let original = "Greeting:\n  message \"Hello\"\n";
        fs::write(&input, original).unwrap();

        let error = format_file(&input, false, true, 4).unwrap_err();
        assert!(error.contains("needs formatting"));
        assert_eq!(fs::read_to_string(&input).unwrap(), original);

        fs::write(&input, "Greeting:\n    message \"Hello\"\n").unwrap();
        assert!(format_file(&input, false, true, 4).unwrap().is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn format_respects_indent_and_reports_parse_errors() {
        let dir = temp_dir("format-indent");
        let input = dir.join("greeting.ytl");
        fs::write(&input, "Greeting:\n  message \"Hello\"\n").unwrap();
        assert_eq!(
            format_file(&input, false, false, 2).unwrap().unwrap(),
            "Greeting:\n  message \"Hello\"\n"
        );

        fs::write(&input, "Greeting:\n    motd \"unclosed\n").unwrap();
        let error = format_file(&input, false, false, 4).unwrap_err();
        assert!(error.contains("unclosed literal"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compile_arguments_have_file_path_hints() {
        let command = Cli::command();
        let compile = command.find_subcommand("compile").unwrap();
        for name in ["input", "output"] {
            let argument = compile
                .get_arguments()
                .find(|argument| argument.get_id() == name)
                .unwrap();
            assert_eq!(argument.get_value_hint(), ValueHint::FilePath);
        }
        let check = command.find_subcommand("check").unwrap();
        let input = check
            .get_arguments()
            .find(|argument| argument.get_id() == "input")
            .unwrap();
        assert_eq!(input.get_value_hint(), ValueHint::FilePath);
    }

    #[test]
    fn parses_check_options() {
        let cli = Cli::try_parse_from([
            "ytl",
            "check",
            "greeting.ytl",
            "--realm",
            "prod",
            "--format",
            "json",
            "--quiet",
            "--no-security",
        ])
        .unwrap();
        match cli.command {
            Command::Check {
                input,
                realm,
                format,
                quiet,
                no_security,
            } => {
                assert_eq!(input, PathBuf::from("greeting.ytl"));
                assert_eq!(realm.as_deref(), Some("prod"));
                assert_eq!(format, CheckFormat::Json);
                assert!(quiet);
                assert!(no_security);
            }
            _ => panic!("expected check command"),
        }
    }

    #[test]
    fn check_clean_file_reports_ok_without_writing_output() {
        let dir = temp_dir("check-clean");
        let input = dir.join("server.ytl");
        fs::write(&input, "Server:\n    port 8080\n").unwrap();

        let outcome = check_file(&input, None, false).unwrap();
        assert!(!outcome.blocking());
        assert!(outcome.findings.is_empty());
        assert_eq!(
            render_check_text(&input, &outcome, false),
            format!("Checked {}: ok\n", input.display())
        );
        assert_eq!(render_check_text(&input, &outcome, true), "");
        let report: serde_json::Value =
            serde_json::from_str(&render_check_json(&input, &outcome)).unwrap();
        assert_eq!(report["ok"], true);
        assert_eq!(report["errors"], 0);
        assert_eq!(report["findings"].as_array().unwrap().len(), 0);
        assert!(!dir.join("server.json").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn check_security_findings_block_and_are_reported_as_json() {
        let dir = temp_dir("check-security");
        let input = dir.join("server.ytl");
        fs::write(&input, "Server:\n    meta > ipv4 169.254.169.254\n").unwrap();

        let outcome = check_file(&input, None, false).unwrap();
        assert!(outcome.blocking());
        assert_eq!(outcome.blocking_count(), 1);
        assert_eq!(outcome.findings[0].severity, CheckSeverity::SecurityWarning);
        let text = render_check_text(&input, &outcome, false);
        assert!(text.contains("security warning"), "{text}");
        assert!(text.contains("Cloud Metadata"), "{text}");
        assert!(!text.contains("not compiled"), "{text}");

        let report: serde_json::Value =
            serde_json::from_str(&render_check_json(&input, &outcome)).unwrap();
        assert_eq!(report["ok"], false);
        assert_eq!(report["errors"], 1);
        assert_eq!(report["findings"][0]["severity"], "security_warning");
        assert!(
            report["findings"][0]["message"]
                .as_str()
                .unwrap()
                .contains("Cloud Metadata")
        );

        let disabled = check_file(&input, None, true).unwrap();
        assert!(!disabled.blocking());
        assert!(disabled.findings.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn check_resolver_errors_include_positions_and_block() {
        let dir = temp_dir("check-resolver");
        let input = dir.join("server.ytl");
        fs::write(&input, "Server:\n    value *Missing.field\n").unwrap();

        let outcome = check_file(&input, None, false).unwrap();
        assert!(outcome.blocking());
        let finding = &outcome.findings[0];
        assert_eq!(finding.severity, CheckSeverity::Error);
        assert_eq!(finding.line, Some(2));
        assert!(finding.message.contains("Missing"), "{finding:?}");
        let text = render_check_text(&input, &outcome, false);
        assert!(text.contains(":2:"), "{text}");
        assert!(text.contains("error:"), "{text}");

        let report: serde_json::Value =
            serde_json::from_str(&render_check_json(&input, &outcome)).unwrap();
        assert_eq!(report["findings"][0]["severity"], "error");
        assert_eq!(report["findings"][0]["line"], 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn check_placeholder_is_ok_and_quiet_hides_success() {
        let dir = temp_dir("check-placeholder");
        let input = dir.join("server.ytl");
        fs::write(&input, "Server:\n    host $HOST\n").unwrap();
        fs::write(dir.join(".env"), "HOST=secret\n").unwrap();

        let outcome = check_file(&input, None, false).unwrap();
        assert!(!outcome.blocking());
        assert!(outcome.findings.is_empty(), "{outcome:#?}");
        let text = render_check_text(&input, &outcome, false);
        assert!(text.contains("Checked"), "{text}");
        assert!(text.contains(": ok"), "{text}");
        assert!(!text.contains("secret"), "{text}");
        assert_eq!(render_check_text(&input, &outcome, true), "");
        let report: serde_json::Value =
            serde_json::from_str(&render_check_json(&input, &outcome)).unwrap();
        assert_eq!(report["warnings"], 0);
        assert_eq!(report["errors"], 0);
        assert_eq!(report["ok"], true);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn check_missing_file_is_an_io_error() {
        let dir = temp_dir("check-missing");
        let error = check_file(&dir.join("missing.ytl"), None, false).unwrap_err();
        assert!(error.contains("cannot read input"), "{error}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn explain_uses_shared_security_docs() {
        let rule = explain_target("security.ipv4.metadata").unwrap();
        assert!(rule.starts_with("security.ipv4.metadata\n\nHides:"), "{rule}");
        assert!(rule.contains("IMDS"), "{rule}");
        assert!(rule.contains("Why it is risky:"), "{rule}");

        let category = explain_target("security.ipv4").unwrap();
        assert!(category.starts_with("security.ipv4.all\n\n"), "{category}");
        for rule_name in ytl_core::directives::security_rules_for("ipv4") {
            assert!(category.contains(rule_name), "{category}");
        }

        let all = explain_target("security.*").unwrap();
        for doc in SECURITY_RULE_DOCS {
            assert!(all.contains(&doc.code()), "missing {} in explain output", doc.code());
        }

        assert!(explain_target("security.ipv4.bogus").is_err());
        assert!(explain_target("ipv4.metadata.extra").is_err());
    }
}
