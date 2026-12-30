use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use ytl_core::cli_security::{CliFindingSeverity, validate_compile_security};
use ytl_core::locales::load_locale;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ytl-cli-security-{}-{}-{}",
        name,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(root: &Path, relative: &str, content: &str) -> PathBuf {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&path, content).unwrap();
    path
}

#[test]
fn security_scan_recurses_into_included_dependencies() {
    let root = temp_dir("deps");
    write_file(
        &root,
        "inc.ytl",
        "Base:\n    meta > ipv4 169.254.169.254\n",
    );
    write_file(
        &root,
        "parts/part.ytl",
        "Part:\n    redis > port 6379\n",
    );
    let main = write_file(
        &root,
        "main.ytl",
        "Include \"inc.ytl\"\nInclude \"parts/part.ytl\"\n\nServer:\n    value 1\n",
    );

    let report = validate_compile_security(&main, true, &load_locale("en"));
    assert_eq!(report.blocking.len(), 2, "{report:#?}");
    assert!(
        report.blocking.iter().any(|finding| {
            finding.path.file_name().and_then(|name| name.to_str()) == Some("inc.ytl")
                && finding.message.contains("Cloud Metadata")
        }),
        "{report:#?}"
    );
    assert!(
        report.blocking.iter().any(|finding| {
            finding.path.file_name().and_then(|name| name.to_str()) == Some("part.ytl")
                && finding.message.contains("Sensitive Management or Database Port")
        }),
        "{report:#?}"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn security_scan_handles_include_cycles_and_ignores_placeholders() {
    let root = temp_dir("cycle");
    write_file(&root, ".env", "A=169.254.169.254\nB=6379\n");
    write_file(
        &root,
        "a.ytl",
        "Include \"b.ytl\"\n\nA:\n    meta > ipv4 $A\n",
    );
    write_file(
        &root,
        "b.ytl",
        "Include \"a.ytl\"\n\nB:\n    redis > port $B\n",
    );
    let main = root.join("a.ytl");

    let report = validate_compile_security(&main, true, &load_locale("en"));
    assert!(report.blocking.is_empty(), "{report:#?}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn many_placeholders_produce_no_findings() {
    let root = temp_dir("many-placeholders");
    let mut source = String::from("Server:\n");
    for index in 0..50 {
        source.push_str(&format!("    value{index} $VAR{index}\n"));
    }
    let main = write_file(&root, "main.ytl", &source);

    let report = validate_compile_security(&main, true, &load_locale("en"));
    assert!(report.blocking.is_empty(), "{report:#?}");

    let disabled = validate_compile_security(&main, false, &load_locale("en"));
    assert!(disabled.blocking.is_empty(), "{disabled:#?}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn security_scan_blocks_info_findings_and_respects_allow() {
    let root = temp_dir("info-allow");
    let main = write_file(
        &root,
        "main.ytl",
        "Server:\n    doc > ipv4 192.0.2.1\n",
    );
    let report = validate_compile_security(&main, true, &load_locale("en"));
    assert_eq!(report.blocking.len(), 1, "{report:#?}");
    assert_eq!(report.blocking[0].severity, CliFindingSeverity::Info);
    assert!(report.blocking[0].message.contains("Documentation Test Network"));

    fs::write(
        &main,
        "#allow<security.ipv4.test_net>\nServer:\n    doc > ipv4 192.0.2.1\n",
    )
    .unwrap();
    let allowed = validate_compile_security(&main, true, &load_locale("en"));
    assert!(allowed.blocking.is_empty(), "{allowed:#?}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn disabling_security_skips_blocking_findings() {
    let root = temp_dir("no-security");
    let main = write_file(
        &root,
        "main.ytl",
        "Server:\n    meta > ipv4 169.254.169.254\n    host $HOST\n",
    );

    let checked = validate_compile_security(&main, true, &load_locale("en"));
    assert_eq!(checked.blocking.len(), 1, "{checked:#?}");
    assert!(checked.blocking[0].message.contains("Cloud Metadata"));

    let disabled = validate_compile_security(&main, false, &load_locale("en"));
    assert!(disabled.blocking.is_empty(), "{disabled:#?}");

    let _ = fs::remove_dir_all(&root);
}
