# YTL Agent Guide

YTL (Yggdrasil Template Language) is an indented configuration language with native network/game values, block inheritance, realms, composition, and an LSP validator. This file is the concise source of truth for agents working in this repository.

The current release line is `v0.5.0`; Cargo crates use `0.5.0`, the CLI/LSP versions derive from package metadata, and the VS Code extension uses its separate marketplace version `1.5.0`.

## Repository Map

- `ytl-core/src/` - language implementation:
  - `lexer.rs` - tokens, strings, comments, regex literals, paths, IPv6/port tokenization.
  - `cst_parser.rs` - lossless CST grammar for blocks, arrays, `Include`, `Template`, `Const`, and error recovery.
  - `syntax.rs` - rowan node/token kinds.
  - `cst_validator.rs` - LSP diagnostics, type validation, inheritance/reference/template checks, and security diagnostics.
  - `cli_security.rs` - CLI compile security scan over the input and recursive `Include` dependencies; `$VAR` placeholders are ignored.
  - `validators.rs` - strict scalar/network validators and Unicode homoglyph/separator checks.
  - `resolver.rs` - resolved document model: values, inheritance, realms, templates, includes, references, finite-number checks.
  - `model.rs` - serializable `ResolvedDocument`/`ResolvedValue` shapes.
  - `export/json.rs`, `export/yaml.rs` - CLI exporters.
  - `security.rs`, `security_helpers.rs` - SSRF and value security rules.
  - `security_docs.rs` - single-source localized security rule documentation and markdown formatters used by LSP hover and CLI `explain`.
  - `directives.rs` - `#allow` parsing and scoping.
  - `warden.rs` - hidden/bidi/control character checks and include path validation.
  - `formatter.rs` - canonical formatter (`format_source`, `format_source_with_options`, `FormatOptions`, `FormatError`).
  - `templates.rs`, `append.rs`, `locales.rs`.
- `ytl-core/locales/{en,ru}.ytl` - localized diagnostic strings and type descriptions. Add both when adding diagnostics.
- `ytl-core/tests/` - integration tests and stress fixtures.
  - Active fixtures are in `ytl-core/tests/stress/fixtures/`.
  - Root `tests/stress/` has duplicate legacy fixtures; prefer the `ytl-core` copies.
- `ytl-cli-config/src/main.rs` - `ytl` binary: `compile`/`build`, `check`, `format`/`fmt`, `explain`, and `completions`.
- `ytl-lsp/` - LSP server implementation (hover, completion, formatting, code actions, inlay hints, diagnostics).
- `bin/ytl.exe`, `bin/ytl-lsp.exe` - prebuilt binaries; may be stale relative to source.

## Build, Test, and Formatting

Useful commands:

```powershell
cargo check --workspace
cargo test --workspace
cargo test -p ytl-core --test resolved_model
cargo test -p ytl-core --test format
cargo test -p ytl-core --test templates
cargo test -p ytl-core --test typed_arrays
cargo test -p ytl-core --test append_fields
cargo test -p ytl-core --test allow_directive_scope
cargo test -p ytl-core --test stress
cargo build --release -p ytl-cli-config
cargo build --release -p ytl-lsp
```

- There is no separate lint configuration in the workspace; `cargo check`/`cargo test` are the gate.
- Preserve the lossless CST invariant: lexer/parser tests assert token/CST text concatenation round-trips input exactly.
- Avoid workspace-wide formatting while unrelated changes are present; it can touch unrelated work. Make surgical edits and run targeted checks.

## Critical Implementation Contracts

- The CST is lossless; recovery must preserve all input bytes as trivia/error nodes.
- Formatter contract: `ytl-core/src/formatter.rs` never changes string/regex/comment/multiline-token contents, preserves `LF`/`CRLF` and blank lines, keeps `#allow` directive scope, and returns `FormatError` for unclosed literals, unterminated block comments, or unbalanced delimiters. LSP `textDocument/formatting` returns no edits on formatting errors; VS Code defaults to format on save via `Regent.ytl`; CLI `format` defaults to stdout, `--write` rewrites, `--check` fails without modifying files.
- Two execution paths differ intentionally:
  - `ytl compile` tokenizes/parses, resolves with `resolve_with_base_dir`, then calls `cli_security::validate_compile_security(input, !no_security, ...)`. It reports syntax/resolver errors, recursively validates literal security findings across the input and all `Include` dependencies, blocks on security warning/info unless `--no-security`, and never reads `.env`/process environment. `$VAR` placeholders stay unexpanded and produce no warnings.
  - LSP/diagnostics call `cst_validator::validate`, which runs validation, inheritance, references, templates, `#allow`, and security checks.
- Keep strict types synchronized:
  - `validators::STRICT_TYPES` is the canonical list accepted after `>`.
  - `cst_validator::validate_typed_scalar` and completion providers must match it.
  - `templates::TEMPLATE_TYPES` is the (slightly different) set accepted in template parameter signatures.
- New diagnostics: add localized fields/strings in both `en.ytl` and `ru.ytl`, then register them in `locales.rs`.
- New security rules: update `directives::SECURITY_RULES` and `security.rs`/helpers, then add coverage in `allow_directive_scope.rs`, `append_fields.rs`, and stress fixtures as appropriate.
- New resolved shapes: update `model::ResolvedValue`, `resolver.rs`, both exporters, and `resolved_model.rs`/`yaml_export.rs`.

## Language Reference

### Layout and Lexical Rules

- Indentation defines nesting. Use spaces (four-space steps in examples). Field values may contain multiple tokens and multiline arrays/strings.
- A field is `name value` with **no** `=` and no colon. A block header ends with `:` and has no braces unless declaring parents.
- Canonical comments: `// line`, `# line`, `/* block */`. They are not comments inside quoted strings, URLs, regex literals, or hex colors.
- Booleans: only `@true` / `@false` are accepted; bare `true` / `false` are diagnosed as errors with a hint to use the `@` prefix.
- Numbers: integers, decimals, signs/exponents where valid; non-finite values are rejected at resolve time (`NaN`, `inf`, `1e309`, `inf%`, non-finite ranges/vectors/arrays).
- Strings: double- or single-quoted. `#` and `//` inside quotes are literal. Backslashes are preserved literally (no C-style escape decoding). Multiline quoted strings are supported; common indentation is stripped and outer blank line trimmed.
- `$DB_HOST` and file paths such as `C:\YTL\config.ytl` are plain strings; there is no environment-variable expansion, and `.env`/process environment are never read. `$VAR` placeholders are not type- or security-checked and produce no diagnostics, hints, or warnings.
- Regex literals use `y'...'`. Lookaround is unsupported and diagnosed.

### Blocks, Inheritance, and Fields

```ytl
Base:
    Const id > uuid 550e8400-e29b-41d4-a716-446655440000
    health 100

Child{Base}:
    health 50

Dual{Base, Other}:
    name "dual"
```

- `Child{Parent}:` inherits parent fields; later listed parents overwrite earlier ones, then template expansion, direct fields, and the active `Realm` declared in that block apply in that order. Parent `Realm` overlays are not inherited.
- A plain duplicate field in a child overwrites the inherited value. A `Const` field cannot be modified by inheritance, templates, direct fields, realms, or another `Const`.
- `Const field value` or `Const field > type value` marks a field immutable.
- Multiple names (`Goblin, Bat:`) parse, but the resolver indexes only the first name (`Goblin`). Use one name per block unless you specifically need the tolerated syntax.
- Nested blocks are nested values. Block definitions can appear after references; lookup indexes the whole document first.

### Realms

```ytl
Server:
    host "dev.local"
    port 8080
    Realm "prod":
        host "prod.example.com"
        port 443
```

- `Realm "name":` overlays the parent block's fields when the realm matches. `--realm prod` in the CLI selects it; realm names match exactly. An unknown `--realm X` fails with `unknown realm 'X'` and produces no artifact.
- Realm overlays are scoped to the declaring block and do not propagate through inheritance: a child inherits the parent's base fields, then its own direct fields and any `Realm` declared in the child apply.
- Without `--realm`, realm blocks are ignored. `--all-realms` compiles the base document plus one artifact per declared realm.
- A realm cannot modify a `Const` field.
- `Include` and `+` fields are ignored inside realm bodies by the resolver.

### Literal Values and Resolved Shapes

| YTL literal | Resolved/exported shape |
|---|---|
| `"text"`, `'text'`, `$ENV` | JSON/YAML string |
| `42` | integer |
| `3.5`, `1e3` | float |
| `@true`, `@false` | boolean |
| `13~30` | `{ "min": 13.0, "max": 30.0 }`; `min > max` is an error |
| `25%` | number `25.0` |
| `(1, 2)` | `{ "x": 1.0, "y": 2.0 }` |
| `(1, 2, 3)` | `{ "x": 1.0, "y": 2.0, "z": 3.0 }` |
| `(255, 0, 0, 255)` | `{ "r": 255, "g": 0, "b": 0, "a": 255 }` (each component integer 0..255) |
| network literal | string (e.g. `"10.0.0.1"`, `"[2001:db8::1]:8080"`) |
| `[1, 2, 3]` | array |
| indented list block | array (see below) |

Vectors accept commas or whitespace separators and 2-4 numeric components. RGBA requires 4 integer components in 0..255.

### Strict Types (`>` operator)

Only these 12 types are accepted after `>` by the validator:

| Type | Valid example |
|---|---|
| `ipv4` | `1.1.1.1` |
| `ipv4.port` | `1.1.1.1:1200` |
| `ipv6` | `2001:db8::1` |
| `ipv6.port` | `[2001:db8::1]:1200` |
| `cidr` | `192.168.1.0/24` |
| `cidr.port` | `192.168.1.0/24:1200` |
| `mac` | `00:11:22:33:44:55` |
| `uuid` | `550e8400-e29b-41d4-a716-446655440000` |
| `port` | `8080` |
| `email` | `user@example.com` |
| `url` | `https://example.com/path` |
| `regex` | `y'^[a-z]+$'` |

```ytl
Server:
    bind > ipv4 10.20.30.40
    listen > ipv6.port [2001:db8::1]:8080
    subnet > cidr 10.0.0.0/8
    endpoint > url https://example.com/api
    pattern > regex y'^[a-z0-9_-]{1,64}$'
```

- IPv6 with port must be bracketed: `[::1]:8080` under `ipv6.port`. Bare `[::1]` is invalid for plain `ipv6`.
- `int`, `float`, `bool`, `range`, `percentage`, `vec2`, `vec3`, `vector`, `rgba`, `string`, and aliases such as `integer`/`number` are accepted as resolver type hints, but they are **not** strict validator types in fields. Do not use them after `>` in user-facing YTL fields; the LSP will report an unknown type.
- Template parameter signatures use their own list: `string`, `int`, `float`, `bool`, `range`, `percentage`, `vec2`, `vec3`, `ipv4`, `ipv4.port`, `ipv6`, `ipv6.port`, `cidr`, `cidr.port`, `mac`, `uuid`, `port`, `email`, `url`, `regex`. There is no `var` or `rgba` template type.

### Arrays and List-Block Shorthand

```ytl
Config:
    nums [1, 2, 3,]
    ips > ipv4 [
        1.1.1.1
        2.2.2.2,
    ]
    maps:
        "de_dust2"
        "de_inferno"
```

- Inline arrays allow trailing commas and mixed untyped values.
- Multiline arrays allow commas and/or newlines as separators, arbitrary blank lines/indentation, comments inside brackets, and trailing commas. Typed arrays validate each element individually; omit the inline type on the element.
- A `key:` block containing only indented bare lines and no child fields/blocks is resolved as an array of those lines. Do not mix bare list lines with `key value` fields in that block.
- `key[...]` and `key [...]` both lex; use a space for readability.
- A value with extra tokens after a literal (for example `50% 1~5`) is treated as a string, not as a structured chance range. Use an array or nested block for structured data.

### References

```ytl
Master:
    ip > ipv4 93.184.216.34
    Zone:
        port > port 8080

Client:
    connect_ip *Master.ip
    connect_port > port *Master.Zone.port
```

- `*Block.field` and `*Block.Nested.field` are supported; forward/backward references and chains resolve.
- References can target `Const` fields. Untyped references inherit the target type; explicit typed references require compatible types (`> Port *Master.ip` reports a mismatch).
- Missing blocks/fields, invalid syntax, chains with mismatches, and cycles are diagnosed.

### Templates

```ytl
Template Weapon(name > string, damage > range):
    label name
    damage damage

IronSword: Weapon("Iron Sword", 5~10)
```

- Parameters must have explicit `> type` annotations from the template type list; unknown parameter types (including `var` and `rgba`) are diagnosed. `percentage` accepts finite numeric literals with a trailing `%` (e.g. `12%`); `vec2`/`vec3` accept only `(x, y)`/`(x, y, z)` with exact finite arity; `bool` accepts only `@true`/`@false`. These are template parameter types, not strict `>` field types.
- Calls are positional; multiline calls and trailing commas are supported. Overloads are selected by arity and argument type matching; duplicate signatures, arity/type mismatches, unknown templates, empty bodies with parameters, and recursive cycles are diagnosed.
- Template bodies expand into fields; parameter substitutions inherit declared types into typed body fields and can trigger security diagnostics.

### Include

```ytl
Include "base.ytl", "ytl://shared/stats.ytl"

Hero:
    health 100
```

- Place `Include` at document root before blocks. It accepts comma-separated `.ytl` targets, relative/absolute/drive paths, optional `ytl://`, and quoted paths (for spaces or `#`). Includes import block and template definitions for lookup/inheritance/calls; they do not merge root fields.
- `Include` targets must end in `.ytl` (case-insensitive). Empty list elements/trailing commas are invalid; invalid extensions and hidden/bidi characters are diagnosed.
- Relative paths resolve from the including file's directory in the resolver.

### Append Fields

```ytl
Server:
    port > port 8080
    +port 8443
    INT [1, 2]
    +INT [3]
    -INT [1]
```

- Scalar `+field value` is checked by `cst_validator` against an earlier explicit typed declaration in the same block scope (it does not cross block boundaries).
- The appended scalar value must match the inherited type; explicit type syntax on `+field` is rejected, as is appending to an untyped or undeclared scalar field.
- Array fields support mutations in the same block, Realm overlays, and inherited fields: `+field [values]` appends elements, and `-field [values]` removes matching elements. Mutations overlay the base/parent array rather than replacing it; an inherited or overlay `+field [values]` creates the array when the field is absent. `Const` arrays cannot be mutated. Removing every element is rejected (at least one must remain). LSP completion inside `-field [ ... ]` suggests remaining elements of the declared array, including Realm and inherited declarations.

### `#allow` Security Directives

```ytl
#allow<security.ipv4.metadata>
Server:
    metadata > ipv4 169.254.169.254
    # granular or category directives can be scoped
    #allow<security.port.dangerous>
    redis > port 6379
```

- Preferred syntax: `#allow<security.TYPE>` and granular `#allow<security.category.rule>`. Also supported: `security.*`, wildcard `security.category.ALL` (case-insensitive `ALL`), category-wide `security.category`/`security.category.all`, and legacy `#allow(security.TYPE)`.
- A directive at column 0 is document-wide for every block/field in the file. An indented directive applies to the next non-comment code line; before a block header it covers that block and its descendants, before a field it covers just that field. Stacked directives accumulate.
- Only security diagnostics are suppressed; value validation errors remain. An info-level warning suppressed by a category may require `security.category.all` or category wildcard rather than a granular rule.
- Unknown types/rules are reported with the directive's range.

## Security Diagnostics and SSRF Coverage

Security checks run in `cst_validator`/LSP and in `ytl compile` through `cli_security`. They produce warning/info diagnostics for typed values and appends, and can be suppressed by `#allow`. CLI compilation blocks on any security warning/info in the input or recursive `Include` dependencies unless `--no-security` is passed. `$VAR` placeholders are not checked and produce no warnings.

`SECURITY_TYPES` is exactly:

```text
cidr, ipv4, ipv6, uuid, port, url, mac, regex
```

Exact `SECURITY_RULES`:

| Category | Rule IDs |
|---|---|
| `ipv4` | `obfuscated_ip`, `wildcard_dns`, `metadata`, `reserved_block`, `unspecified`, `loopback_edge`, `loopback_alt`, `benchmark`, `6to4_relay`, `link_local`, `cgnat`, `broadcast`, `multicast`, `class_e`, `test_net` |
| `ipv6` | `obfuscated_ip`, `wildcard_dns`, `metadata`, `ipv4_mapped`, `ipv4_translated`, `unspecified`, `test_net`, `link_local`, `multicast`, `ipv4_compatible`, `reserved_block`, `6to4_relay`, `benchmark`, `eui64` |
| `cidr` | `obfuscated_ip`, `wildcard_dns`, `any`, `too_large`, `metadata`, `link_local`, `loopback`, `cgnat`, `host_bits` |
| `mac` | `zero`, `broadcast`, `multicast`, `l2_proto`, `ipv6_mcast`, `vrrp_hsrp`, `dummy` |
| `uuid` | `nil`, `max`, `variant`, `v1`, `v1_rand`, `v2`, `hash_based`, `dummy`, `v7_time` |
| `port` | `teapot`, `coffee`, `pigeon`, `evil`, `truths`, `zero`, `cleartext`, `privileged`, `dangerous`, `ephemeral` |
| `url` | `encoded_control`, `invalid_host`, `dangerous_scheme`, `scheme_not_allowed`, `credentials`, `internal_host`, `oast`, `cleartext_http` |
| `regex` | `redos`, `no_anchors`, `greedy`, `unescaped_dot` |

Important SSRF/value signals:

- IPv4/IPv6/CIDR checks cover private/local ranges, loopback, link-local, CGNAT, multicast/broadcast, benchmarking, TEST-NET, 6to4 relay, unspecified/reserved, CIDR `0.0.0.0/0`, oversized prefixes, and host bits.
- Cloud metadata IPv4 addresses: `169.254.169.254`, `169.254.170.2`, `169.254.170.23`, `168.63.129.16`, `100.100.100.200`, `100.100.2.136`, `100.100.2.138`, `192.0.0.192`, `100.125.1.250`, `100.125.129.250`, `183.60.83.19`, `183.60.82.98`, `10.96.0.1`, `172.17.0.1`, `172.18.0.1`, `192.168.65.1`, `192.168.65.2`, `192.168.49.1`, `192.168.99.100`.
- Cloud metadata IPv6: `fd00:ec2::254`.
- Internal hostnames include `metadata.google.internal`, `metadata.google`, `metadata`, `instance-data`, `metadata.azure.internal`.
- Wildcard DNS/rebinding providers include `nip.io`, `sslip.io`, `traefik.me`, `localtest.me`, `lvh.me`, `1u.ms`, `rbndr.us`, `rebind.network`, plus OAST suffixes.
- Obfuscated IPv4 detection covers decimal/hex 32-bit forms, octal/hex dotted forms, `inet_aton` short forms, percent decoding, zone IDs, and bracket/FQDN normalization.
- Dangerous/notable ports include cleartext, privileged (<1024), dangerous services (e.g. 22, 23, 445, 6379, 3389, 27017), ephemeral (>=49152), and special ports 418/2324, 1149/2549, 3514. `22` and `6379` are canonical test examples for `security.port` rules.

Unicode validation/pitfalls:

- Fake separators rejected/flagged: `U+2236`, `U+A789`, `U+FF1A`, `U+FE55`, `U+FF0E`, `U+2024`, `U+3002`.
- Hyphen-like range/UUID characters flagged: `U+2013`, `U+2014`, `U+2011`, `U+2212`, `U+FE63`, `U+FF0D`.
- `warden` rejects hidden/bidi/control characters: `U+00A0`, `U+200B..U+200F`, `U+202A..U+202E`, `U+2060..U+2069`, `U+FEFF`, and control characters.
- Unicode digits/fullwidth/homoglyph characters in numbers, ranges, IPs, etc. are diagnosed rather than silently normalized.

## CLI Reference

Binary: `ytl` (`ytl-cli-config` package).

```powershell
ytl compile <INPUT> [--realm <NAME> | --all-realms] [--pretty | --minify]
                        [--to json|yaml] [-o <PATH> | --stdout] [--no-security]
ytl build <INPUT> ...                 # alias for compile
ytl check <INPUT> [--realm <NAME>] [--format text|json] [--quiet] [--no-security]
ytl format <INPUT> [--write | --check] [--indent <SPACES>]
ytl fmt <INPUT> ...                   # alias for format
ytl explain <security.category[.rule] | security.*>
ytl completions <bash|elvish|fish|powershell|zsh>
```

- Default format is pretty JSON, written beside the input as `<stem>.json` and printed as `Compiled <input> -> <output>`.
- `--to yaml` writes `<stem>.yaml`; YAML output does not support `--minify`/`--compact` (exact error: `YAML output does not support --minify/--compact`).
- With `--realm X`, default output is `<stem>_<realm_lower>.json`/`.yaml`; the unsuffixed base artifact is never overwritten. `--all-realms` writes the base artifact plus every realm artifact, fails with `no realms found in <input>` when no realm is declared, and conflicts with `--realm`, `-o/--output`, and `--stdout`.
- `--minify` (visible alias `--compact`) produces compact JSON. `--pretty` exists but the implementation treats pretty-by-default and ignores it; do not rely on it to override another flag.
- `--stdout` prints rendered output and does not create a file; it conflicts with `-o/--output`.
- `--realm <NAME>` selects a matching `Realm` overlay during resolution; unknown names fail with `unknown realm '<NAME>'` and exit nonzero without creating/overwriting files.
- `compile` runs `cli_security::validate_compile_security` after resolution. Security warning/info findings print `<path>:<line>:<col>: YTL: security warning|info: <message>` to stderr and exit failure before any output is written, ending with `<input>: not compiled due to security issues (use --no-security to override)`; `--no-security` skips security checks. The CLI never reads `.env`/process environment or expands `$VAR` placeholders; placeholders produce no warnings. Syntax or resolver failures print `<path>:<line>:<col>: <message>` to stderr and exit failure, ending with `<input>: not compiled due to errors`.
- `check` runs the same syntax/resolution and security checks as `compile` without writing any output file. Text mode prints findings plus `Checked <input>: ok`; `--quiet` suppresses the success line. `--format json` prints `{ input, ok, errors, warnings, findings }` with severities `error`, `security_warning`, and `security_info`; `warnings` is always `0`. Exit codes: `0` clean, `1` resolver errors or blocking security findings, `2` unreadable input/argument errors. `--realm` and `--no-security` behave as in `compile`.
- `explain` prints localized English markdown from `ytl_core::security_docs` for a rule (`security.ipv4.metadata`), a category (`security.ipv4` / `security.ipv4.all`), or `security.*`; unknown targets fail.
- `format` defaults to printing the formatted document to stdout without modifying the input. `--write` rewrites in place only when changed and prints `Formatted <input>`; `--check` makes no changes and exits failure with `<path>: needs formatting` when the input differs. `--indent` defaults to 4 and accepts a custom space width. Format failures print `<path>:<line>:1: <message>` to stderr.
- PowerShell completions show only canonical long options (no `-h`, `-V`, `-o`, or `--compact` duplicates; `--no-security` and `--all-realms` are canonical), complete `compile`/`build`/`check` input with `.ytl` files, complete `-o/--output` with any files, suggest flags after the input, complete `--to` with `json`/`yaml`, and complete `check --format` with `text`/`json`; `--realm`, `--to`, and `--format` are excluded from file completion. `format`/`fmt` input completion accepts `.ytl` files; `--indent` values are not file-completed.

## Minimal Verified Example

```ytl
Template Weapon(name > string, damage > range):
    label name
    damage damage

Base:
    Const id > uuid 550e8400-e29b-41d4-a716-446655440000
    enabled @true

Server{Base}:
    host "example.com"
    bind > ipv4 10.20.30.40
    listen > ipv6.port [2001:db8::1]:8080
    subnet > cidr 10.0.0.0/8
    endpoint > url https://example.com/api
    ports > port [
        80,
        443,
    ]
    maps:
        "de_dust2"
        "de_inferno"
    notes [
        1,
        2,
    ]
    motd "
        Welcome
        Line 2
    "
    damage 13~30
    speed 1.5
    chance 25%
    color (255, 0, 0, 255)
    position (1, 2, 3)
    pattern y'^[a-z]+$'
    target *Other.value
    Realm "prod":
        host "prod.example.com"
        port > port 443

Other:
    value 42

Dual{Base, Other}:
    name "dual"

IronSword: Weapon("Iron Sword", 5~10)
```

Verified behavior for this example with `ytl compile <file> --realm prod --stdout --minify`: inheritance merges `id`/`enabled` into `Server` and `Dual`, realm overlays `host` and `port`, `maps` becomes an array, multiline `motd` dedents to `Welcome\nLine 2`, vectors/ranges/color become structured objects, references resolve to `42`, and templates expand `label`/`damage`.

## Change Checklist

- Parser/lexer change: add lossless/text-range tests; keep error recovery.
- Resolver/model change: update JSON and YAML exporters plus `resolved_model`/`yaml_export` tests.
- Type/security change: update strict/template type tables, locales, diagnostics, and allow-directive tests.
- CLI change: update `ytl-cli-config/src/main.rs` unit tests and completion behavior.
- Finish with targeted `cargo test` plus `cargo check --workspace`; do not leave generated files outside ignored build/test temp locations.
