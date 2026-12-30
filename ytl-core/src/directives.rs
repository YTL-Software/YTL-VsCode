use std::collections::HashMap;

pub const SECURITY_TYPES: &[&str] = &[
    "cidr", "ipv4", "ipv6", "uuid", "port", "url", "mac", "regex",
];

pub const SECURITY_RULES: &[(&str, &[&str])] = &[
    (
        "ipv4",
        &[
            "obfuscated_ip",
            "wildcard_dns",
            "metadata",
            "reserved_block",
            "unspecified",
            "loopback_edge",
            "loopback_alt",
            "benchmark",
            "6to4_relay",
            "link_local",
            "cgnat",
            "broadcast",
            "multicast",
            "class_e",
            "test_net",
        ],
    ),
    (
        "ipv6",
        &[
            "obfuscated_ip",
            "wildcard_dns",
            "metadata",
            "ipv4_mapped",
            "ipv4_translated",
            "unspecified",
            "test_net",
            "link_local",
            "multicast",
            "ipv4_compatible",
            "reserved_block",
            "6to4_relay",
            "benchmark",
            "eui64",
        ],
    ),
    (
        "mac",
        &[
            "zero",
            "broadcast",
            "multicast",
            "l2_proto",
            "ipv6_mcast",
            "vrrp_hsrp",
            "dummy",
        ],
    ),
    (
        "uuid",
        &[
            "nil",
            "max",
            "variant",
            "v1",
            "v1_rand",
            "v2",
            "hash_based",
            "dummy",
            "v7_time",
        ],
    ),
    (
        "cidr",
        &[
            "obfuscated_ip",
            "wildcard_dns",
            "any",
            "too_large",
            "metadata",
            "link_local",
            "loopback",
            "cgnat",
            "host_bits",
        ],
    ),
    (
        "port",
        &[
            "teapot",
            "coffee",
            "pigeon",
            "evil",
            "truths",
            "zero",
            "cleartext",
            "privileged",
            "dangerous",
            "ephemeral",
        ],
    ),
    ("regex", &["redos", "no_anchors", "greedy", "unescaped_dot"]),
    (
        "url",
        &[
            "encoded_control",
            "invalid_host",
            "dangerous_scheme",
            "scheme_not_allowed",
            "credentials",
            "internal_host",
            "oast",
            "cleartext_http",
        ],
    ),
];

pub fn security_rules_for(category: &str) -> &'static [&'static str] {
    SECURITY_RULES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(category))
        .map(|(_, rules)| *rules)
        .unwrap_or(&[])
}

pub fn is_known_security_rule(category: &str, rule: &str) -> bool {
    rule.eq_ignore_ascii_case("all")
        || security_rules_for(category)
            .iter()
            .any(|known| known.eq_ignore_ascii_case(rule))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Directive {
    AllowSecurity(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectiveLine {
    pub line: usize,
    pub indent: usize,
    pub directive: Directive,
}

#[derive(Debug, Clone, Default)]
pub struct DirectiveScan {
    pub directives: Vec<DirectiveLine>,
    allow_targets: HashMap<usize, Vec<String>>,
    document_allows: Vec<String>,
}

impl DirectiveScan {
    pub fn allow_for_line(&self, line: usize) -> &[String] {
        self.allow_targets
            .get(&line)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Security types allowed by document-level directives (indent 0).
    ///
    /// These apply to every block and field in the file, regardless of where
    /// the directive appears.
    pub fn document_allows(&self) -> &[String] {
        &self.document_allows
    }

    pub fn allows_for_lines<'a>(&'a self, lines: impl IntoIterator<Item = usize>) -> Vec<String> {
        let mut result = self.document_allows.clone();
        for line in lines {
            for allow in self.allow_for_line(line) {
                if !result
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(allow))
                {
                    result.push(allow.clone());
                }
            }
        }
        result
    }
}

fn leading_indent(line: &str) -> usize {
    line.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

fn is_trailing_comment(rest: &str) -> bool {
    rest.is_empty()
        || rest.starts_with(|c: char| c.is_whitespace())
        || crate::lexer::is_hash_comment_start(rest)
        || rest.starts_with("//")
}

fn parse_security_allow_checked(inside: &str) -> Result<Directive, String> {
    let raw = inside.trim();
    let type_name = raw
        .strip_prefix("security.")
        .ok_or_else(|| raw.to_string())?
        .trim();
    if type_name == "*" {
        return Ok(Directive::AllowSecurity("*".to_string()));
    }

    let normalized = type_name.to_ascii_lowercase();
    let mut parts = normalized.split('.');
    let category = parts.next().unwrap_or("");
    let rule = parts.next();
    if !SECURITY_TYPES.contains(&category) {
        return Err(raw.to_string());
    }

    match (rule, parts.next()) {
        (None, None) => Ok(Directive::AllowSecurity(category.to_string())),
        (Some("all"), None) => Ok(Directive::AllowSecurity(format!("{category}.all"))),
        (Some(rule), None) if is_known_security_rule(category, rule) => {
            Ok(Directive::AllowSecurity(format!("{category}.{rule}")))
        }
        _ => Err(raw.to_string()),
    }
}

fn parse_allow_syntax(line: &str) -> Option<Result<Directive, String>> {
    let trimmed = line.trim_start();

    // Preferred syntax: #allow<security.TYPE>
    if let Some(rest) = trimmed.strip_prefix("#allow<") {
        let close = rest.find('>')?;
        let inside = rest[..close].trim();
        let after = &rest[close + 1..];
        if is_trailing_comment(after) {
            return Some(parse_security_allow_checked(inside));
        }
        return None;
    }

    // Backwards-compatible syntax: #allow(security.TYPE)
    let rest = trimmed.strip_prefix("#allow(")?;
    let close = rest.find(')')?;
    let inside = rest[..close].trim();
    let after = &rest[close + 1..];
    if !is_trailing_comment(after) {
        return None;
    }

    Some(parse_security_allow_checked(inside))
}

pub fn parse_directive_line_checked(line: &str) -> Option<Result<Directive, String>> {
    parse_allow_syntax(line)
}

pub fn parse_directive_line(line: &str) -> Option<Directive> {
    parse_allow_syntax(line)?.ok()
}

pub fn scan(text: &str) -> DirectiveScan {
    let mut result = DirectiveScan::default();
    let mut pending_allows: Vec<String> = Vec::new();

    for (line_idx, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();

        if trimmed.is_empty() {
            continue;
        }

        if let Some(directive) = parse_directive_line(line) {
            let Directive::AllowSecurity(type_name) = &directive;
            let indent = leading_indent(line);
            if indent == 0
                && !result
                    .document_allows
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(type_name))
            {
                result.document_allows.push(type_name.clone());
            }
            pending_allows.push(type_name.clone());
            result.directives.push(DirectiveLine {
                line: line_idx,
                indent,
                directive,
            });
            continue;
        }

        if crate::lexer::is_hash_comment_start(trimmed)
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
        {
            continue;
        }

        if !pending_allows.is_empty() {
            let target = result.allow_targets.entry(line_idx).or_default();
            for allow in pending_allows.drain(..) {
                if !target
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&allow))
                {
                    target.push(allow);
                }
            }
        }
    }

    result
}

pub fn valid_security_allows(text: &str) -> Vec<String> {
    let mut result = Vec::new();
    for directive in scan(text).directives {
        let Directive::AllowSecurity(type_name) = directive.directive;
        if !result
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&type_name))
        {
            result.push(type_name);
        }
    }
    result
}

pub fn security_allowed(allowed: &[String], type_name: &str) -> bool {
    let type_name = type_name.trim().to_ascii_lowercase();
    let type_all = format!("{type_name}.all");
    allowed.iter().any(|allow| {
        let normalized = allow
            .trim()
            .strip_prefix("security.")
            .unwrap_or(allow.trim())
            .to_ascii_lowercase();
        normalized == "*" || normalized == type_name || normalized == type_all
    })
}

pub fn security_rule_allowed(allowed: &[String], rule_code: &str) -> bool {
    let rule_code = rule_code
        .trim()
        .strip_prefix("security.")
        .unwrap_or(rule_code.trim())
        .to_ascii_lowercase();
    let category = rule_code.split('.').next().unwrap_or("");
    let category_all = format!("{category}.all");

    allowed.iter().any(|allow| {
        let normalized = allow
            .trim()
            .strip_prefix("security.")
            .unwrap_or(allow.trim())
            .to_ascii_lowercase();
        normalized == "*"
            || normalized == category
            || normalized == category_all
            || normalized == rule_code
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_angle_allow_directives_for_every_security_type() {
        for type_name in SECURITY_TYPES {
            assert_eq!(
                parse_directive_line(&format!("#allow<security.{type_name}>")),
                Some(Directive::AllowSecurity((*type_name).to_string()))
            );
        }
        assert_eq!(
            parse_directive_line("    #allow< security.* > # reason"),
            Some(Directive::AllowSecurity("*".to_string()))
        );
    }

    #[test]
    fn parses_legacy_parenthesized_allow_directives() {
        assert_eq!(
            parse_directive_line("#allow(security.cidr)"),
            Some(Directive::AllowSecurity("cidr".to_string()))
        );
    }

    #[test]
    fn rejects_incomplete_or_unknown_allow_directives() {
        assert_eq!(parse_directive_line("#allow<security.cidr"), None);
        assert_eq!(parse_directive_line("#allow<security.cidr>x"), None);
        assert_eq!(parse_directive_line("#allow<security.unknown>"), None);
        assert_eq!(parse_directive_line("# allow<security.cidr>"), None);
        assert_eq!(parse_directive_line("# ordinary comment"), None);
    }

    #[test]
    fn allow_targets_next_field_or_block_header() {
        let scan = scan(
            "Block:\n    #allow<security.cidr>\n    net > cidr 0.0.0.0/0\n    other 1\n#allow<security.*>\nNext:\n    p > port 22\n",
        );
        assert_eq!(scan.allow_for_line(2), ["cidr".to_string()]);
        assert!(scan.allow_for_line(3).is_empty());
        assert_eq!(scan.allow_for_line(5), ["*".to_string()]);
    }

    #[test]
    fn document_level_allow_covers_every_root_and_nested_block() {
        let scan = scan(
            "#allow<security.cidr>\nC:\n    inner > cidr 0.0.0.0/0\n    Nested:\n        deep > cidr 1.1.1.1/1\nCs:\n    other > cidr 169.254.169.0/24\n",
        );

        assert_eq!(scan.document_allows(), ["cidr".to_string()]);
        for line in [2, 4, 6] {
            assert!(
                security_allowed(&scan.allows_for_lines([line]), "cidr"),
                "line {line} must be covered by the document-level allow"
            );
        }
    }

    #[test]
    fn document_level_wildcard_covers_every_security_type() {
        let scan =
            scan("#allow<security.*>\nC:\n    inner > cidr 0.0.0.0/0\nCs:\n    other > port 22\n");

        assert_eq!(scan.document_allows(), ["*".to_string()]);
        for type_name in SECURITY_TYPES {
            assert!(security_allowed(&scan.allows_for_lines([2, 4]), type_name));
        }
    }

    #[test]
    fn indented_allow_is_not_document_wide() {
        let scan = scan("Block:\n    #allow<security.cidr>\n    net > cidr 0.0.0.0/0\n");

        assert!(scan.document_allows().is_empty());
    }

    #[test]
    fn parses_granular_allow_directives_and_matches_only_selected_rules() {
        assert_eq!(
            parse_directive_line("#allow<security.ipv4.metadata>"),
            Some(Directive::AllowSecurity("ipv4.metadata".to_string()))
        );
        assert_eq!(
            parse_directive_line("#allow<security.ipv4.ALL>"),
            Some(Directive::AllowSecurity("ipv4.all".to_string()))
        );
        assert_eq!(parse_directive_line("#allow<security.ipv4.bogus>"), None);
        assert_eq!(
            parse_directive_line("#allow<security.ipv4.metadata.extra>"),
            None
        );

        let metadata = vec!["ipv4.metadata".to_string()];
        assert!(security_rule_allowed(&metadata, "security.ipv4.metadata"));
        assert!(!security_rule_allowed(
            &metadata,
            "security.ipv4.link_local"
        ));

        let ipv4_all = vec!["ipv4.all".to_string()];
        assert!(security_rule_allowed(&ipv4_all, "security.ipv4.metadata"));
        assert!(security_rule_allowed(&ipv4_all, "security.ipv4.link_local"));
        assert!(!security_rule_allowed(&ipv4_all, "security.ipv6.metadata"));
        assert!(!security_rule_allowed(&ipv4_all, "security.port.dangerous"));

        let wildcard = vec!["*".to_string()];
        assert!(security_rule_allowed(&wildcard, "security.port.dangerous"));
    }

    #[test]
    fn collects_completed_allow_types_once() {
        let allows = valid_security_allows(
            "#allow<security.cidr>\n#allow(security.cidr)\n#allow<security.port>\n#allow<security.port\n",
        );
        assert_eq!(allows, vec!["cidr".to_string(), "port".to_string()]);
    }
}
