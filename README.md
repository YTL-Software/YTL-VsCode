# YTL (Yggdrasil Template Language) v0.5.0
<img src="icon.jpg" width="96" height="96" align="right" />

***YTL*** is a modern, indented configuration language designed specifically for ***Game Development*** and ***Network Engineering.*** It combines the readability of YAML with reusable inheritance, scoped realm overlays, native domain literals, and a custom Language Server Protocol (LSP) written in Rust.

## Why YTL?

Traditional configuration formats (JSON, YAML, TOML) were designed as data interchange formats. They describe values well, but they do not understand configuration concepts such as environments, inherited blocks, shared templates, network addresses, or game balance stats. As a result, teams often duplicate whole blocks, write glue scripts around merges, or validate strings only after the config has already been loaded.

YTL adds those concepts directly to the language:

- ***Realms*** (environment and difficulty overlays): describe `dev`, `prod`, `Easy`, or `Hardcore` changes next to the block they affect without duplicating the whole document.
- ***Inheritance (`Child{Parent}`)***: reuse base fields, override only what changes, and inherit only the parent's base values — not the parent's realm overlay.
- ***Immutability (`Const`)***: protect critical fields such as ports, IDs, and base stats from accidental overrides in children, templates, or realms.
- ***Native domain types***: IPv4, IPv6, ports, CIDR, MAC, UUID, email, URL, regex, ranges `13~30`, percentages `25%`, vectors `(x, y)`, and RGBA `(r, g, b, a)`.
- ***Array mutations (`+FIELD` / `-FIELD`)***: append or remove elements as overlays instead of rewriting an entire array.
- ***Reusable templates and references***: typed templates expand declarative blocks, and `*Block.field` shares values without copy-paste.
- ***Early validation***: the LSP and `ytl check` catch type errors, broken references, inheritance problems, unsafe values, and security issues before runtime.

### YTL vs JSON, YAML, and TOML

| Capability | YTL | JSON | YAML |
|---|---|---|---|
| Structure | Indentation, block headers, `name value` fields | Braces, brackets, quotes, commas | Indentation and `key: value` mappings |
| Comments | `//`, `#`, and `/* ... */` | Not supported in standard JSON | `#` comments |
| Reuse | Inheritance, templates, typed references, `Include` | No built-in reuse | Anchors and aliases are explicit value reuse, not semantic inheritance or realms |
| Environment / difficulty variants | Scoped `Realm` overlays in the same block | Duplicate files or external merge tooling | Duplicate files or manual anchors |
| Editing arrays | `+FIELD [values]` and `-FIELD [values]` overlays | Replace the whole array | Replace the whole array or duplicate nodes |
| Domain values | Native ranges, percentages, vectors, RGBA, network literals, and strict typed fields | Numbers, strings, booleans, arrays, objects | Scalars and collections with implicit typing pitfalls (`yes`/`no`, version strings) |
| Validation and safety | Strict type diagnostics, `Const`, security checks, `#allow`, and LSP-aware completion | Syntax/schema validation only | Syntax/schema validation and implicit type resolution |
| Primary role | Authoring configuration that compiles to JSON/YAML | Runtime and API data exchange | Human-readable data exchange and tool configuration |

TOML is pleasant for flat configuration and supports comments, but deep nested structures become verbose and it also lacks semantic inheritance, realms, templates, and domain-aware validation.

JSON and YAML remain excellent interchange formats. YTL is an authoring layer for the configuration source: write one readable, validated document and export standard JSON or YAML for engines, tools, and services.

### Why this makes daily configuration work easier

- **One source of truth:** base blocks are written once; children override only their differences and realms stay local to the block that owns the variant.
- **Predictable composition:** a child inherits the parent's base fields, not the parent's realm overlay. If the child needs its own environment variant, it declares its own `Realm`, so overrides are visible in the source.
- **Less duplication:** templates, references, inheritance, and array mutations remove copy-paste when adding a new weapon, server, map, or difficulty mode.
- **Fewer runtime surprises:** `> ipv4`, `> ipv6.port`, `> port`, and other strict types are checked before code generation, while `Const` and security diagnostics catch dangerous edits early.
- **Machine-ready output:** `ytl compile` exports JSON or YAML, so existing engines and pipelines keep working with standard formats.

## Syntax Examples

### Game Development (RPG Balance)

```ytl
Template Weapon(name > string, damage > range):
    label name
    damage damage

Character:
    Const max_health 1000
    health 100
    damage 13~30
    position (10, 5, 2)
    tint (255, 0, 0, 255)
    drop_chance 25%

    Realm "Hardcore":
        health 50
        damage 25~50

Warrior{Character}:
    health 250

IronSword: Weapon("Iron Sword", 5~10)

Loot_Goblin:
    gold_chance 25%
    gold_range 1~5
```

### Network Engineering

```ytl
Server:
    Const host "game-01"
    bind > ipv4 93.184.216.34
    listen > ipv6.port [2606:2800:220:1:248:1893:25c8:1946]:8443
    subnet > cidr 93.184.216.0/24
    gateway > mac 3C:5A:B4:1F:2D:7A
    session > uuid 7a3c1e92-4b8f-4d2a-9c61-2f5e8d0b7a14
    admin_port > port 8443
    contact > email ops@example.com
    api > url https://example.com/api
    route > regex y'^/api/v[0-9]+/$'

    Realm "prod":
        api > url https://prod.example.com/api
        // port 443          <-- Would be rejected because port is Const
```

## Realms

A `Realm "name":` block overlays fields of the block that declares it when the realm is selected with `--realm <NAME>` or `--all-realms`.

Realm overlays are scoped to the declaring block and **do not propagate through inheritance**: a child inherits its parent's base fields, then applies its own direct fields, and finally applies only a `Realm` declared inside the child itself. This keeps derived blocks and test blocks predictable; if a child needs a realm variant, declare it explicitly.

```ytl
Merge:
    INT [1, 24, 366, 54]
    FLOAT [23.21, 324.2, 11.1]
    TEST_INT [2, 1, 765]

    Realm "C":
        +INT [3, 2, 14, 12]
        -FLOAT [11.1]

MergeTEST{Merge}:
    +TEST_INT [3, 2, 1]
    +FLOAT [3.2, 3.4]
```

With `--realm C`:

- `Merge` gets the `C` overlay: `INT [1, 24, 366, 54, 3, 2, 14, 12]`, `FLOAT [23.21, 324.2]`.
- `MergeTEST` inherits the **base** `Merge`: `INT [1, 24, 366, 54]`, `FLOAT [23.21, 324.2, 11.1, 3.2, 3.4]`, `TEST_INT [2, 1, 765, 3, 2, 1]`.
- If `MergeTEST` declared its own `Realm "C":`, that overlay would apply after its direct fields.

CLI behavior:

- `--realm X` writes `<stem>_<realm_lower>.json` or `.yaml` without overwriting the base artifact. Unknown realm names fail with `unknown realm '<NAME>'` and write no file.
- `--all-realms` writes the base artifact plus one artifact per declared realm. It fails with `no realms found in <input>` when no realm is declared and conflicts with `--realm`, `-o/--output`, and `--stdout`.
- A realm cannot modify a `Const` field. `Include` is ignored inside realm bodies, while array mutations follow the same scoping rules as the declaring block.

## Array Mutations

Array fields support overlay mutations in the same block, in realms, and through inheritance:

```ytl
Inventory:
    items ["sword", "potion"]

    Realm "Hardcore":
        +items ["torch"]
        -items ["potion"]
```

- `+FIELD [values]` appends elements.
- `-FIELD [values]` removes matching elements.
- Mutations overlay the base or inherited array rather than replacing it; an inherited or realm `+FIELD` creates the array when it is absent.
- `Const` arrays cannot be mutated, and removing every element is rejected (at least one must remain).
- LSP completion inside `-FIELD [ ... ]` suggests the remaining elements from the block, realm, or inherited parent.

## Strict Types (`>`)

Only these types are accepted after `>` in fields:

| Type | Valid example |
|---|---|
| `ipv4` | `1.1.1.1` |
| `ipv4.port` | `1.1.1.1:1200` |
| `ipv6` | `2001:db8::1` |
| `ipv6.port` | `[2001:db8::1]:1200` |
| `cidr` | `192.168.1.0/24` |
| `cidr.port` | `192.168.1.0/24:1200` |
| `mac` | `00:11:22:33:44:55` |
| `uuid` | `9d261fc6-e45c-436d-972d-b66e3fd76272` |
| `port` | `8080` |
| `email` | `user@example.com` |
| `url` | `https://example.com/path` |
| `regex` | `y'^[a-z]+$'` |

Ranges, percentages, vectors, and RGBA colors are inferred from their literal syntax. Only the 12 types above are accepted after `>`; template parameters use their own annotation list (`string`, `int`, `float`, `bool`, `range`, `percentage`, `vec2`, `vec3`, and the network/domain types), and neither `var` nor `rgba` is a template type.

## Reuse: Include, Inheritance, Templates, and References

```ytl
Include base_stats.ytl, "ytl://shared/stats.ytl"

Base:
    Const id > uuid f163e708-b1b2-4e35-b83b-0026be686f08
    health 100

Child{Base}:
    health 50

Other:
    name "other"

Dual{Base, Other}:
    name "dual"

Master:
    ip > ipv4 93.184.216.34
    Zone:
        port > port 8443

Client:
    connect_ip *Master.ip
    connect_port > port *Master.Zone.port
```

- `Include` must be at document root before blocks; targets must end in `.ytl`. Included blocks and templates are available for inheritance and calls; included root fields are not merged into the output.
- `Child{Parent}:` inherits parent fields; later parents overwrite earlier ones, then template expansion, direct fields, and the active `Realm` declared in that block apply in order. A plain duplicate field overwrites the inherited value, while a `Const` field cannot be modified.
- `Template Name(...):` parameters require explicit types, calls are positional, multiline calls and trailing commas are supported, and overloads are selected by arity and argument types.
- `*Block.field` and `*Block.Nested.field` references resolve forward and backward, follow chains, and preserve target types or report compatible-type mismatches.

## Placeholders and Security

YTL treats `$VAR` as a placeholder, not as an instruction to expand it. `$VAR` remains a plain string in JSON/YAML output, is not type- or security-checked, and does not produce diagnostics, inlay hints, or hover panels. YTL does not read `.env` files or process environment variables.

```ytl
Server:
    host $HOST
    port > port $PORT
```

`ytl compile` and `ytl check` validate security for literal values in the input file and recursively in every `Include` dependency. Security warnings and info diagnostics block compilation and no output is written; `#allow<security...>` directives still suppress them, and `--no-security` skips these checks. `ytl check` runs the same resolver and security checks without writing output and returns exit code `1` for blocking findings or errors.

```ytl
#allow<security.ipv4.metadata>
Server:
    metadata > ipv4 169.254.169.254

    #allow<security.port.dangerous>
    redis > port 6379
```

`#allow` directives support granular rules, category directives, and wildcards. A directive at column 0 applies document-wide; an indented directive applies to the next non-comment code line, covering a block and its descendants or just a field. Use `ytl explain security.ipv4.metadata` to read the same localized documentation shown by LSP hover.

## Tooling and Architecture

YTL is not just a spec; it is a complete ecosystem:

1.  **TextMate Grammar:** syntax highlighting for VS Code, distinguishing versions (`1.2.3`), IP addresses, ranges, comments, and typed fields.

2.  **Rust LSP Server (`ytl-lsp`):**
    - **Diagnostics:** syntax errors, invalid network/domain values, `Const` violations, inheritance/reference/template errors, `Include` validation, `#allow` checks, and security findings in real time.
    - **Formatting:** canonical indentation and spacing with LF/CRLF and blank-line preservation via Format Document (`Shift+Alt+F`) and Format on Save.
    - **Hover and completion:** context-aware suggestions for `Include`, `Realm`, typed fields, and block names. Reference hover is shown for valid values only, so it does not duplicate an error or warning on the same line. `Template` declarations and calls do not show hover.
    - **Signature help:** template call arguments show the template signature, active parameter, and field usage. Parameter-name inlay hints are not shown for template arguments.
    - **Inlay hints:** array size and mutation hints across blocks, realms, inherited fields, and `Include` dependencies.
    - **Interactive inheritance:** when you inherit a block (`Child{Parent}:`), the LSP offers a QuickPick menu to insert inherited fields.

3.  **Rust CLI (`ytl`):**
    - **Compile:** `ytl compile`/`ytl build` exports YTL to JSON or YAML with realm overlays. It supports `--realm`, `--all-realms`, `--minify`/`--compact`, `--stdout`, and `--no-security`. Security findings in the input and all `Include` dependencies block output by default; failed compilations end with `not compiled due to errors` or `not compiled due to security issues`.
    - **Check:** `ytl check` validates syntax, resolution, and security without writing output. Use `--format json` for CI and `--quiet` to suppress the success line. Exit codes are `0` clean, `1` errors/security findings, and `2` input/argument errors.
    - **Format:** `ytl format` prints formatted output by default, `--write` rewrites in place, `--check` fails when formatting is needed, and `--indent` accepts a custom space width. `ytl fmt` is an alias.
    - **Explain:** prints localized security rule documentation from the same source used by LSP hover, for example `ytl explain security.ipv4.metadata` or `ytl explain security.ipv4`.
    - **Completions:** generates shell completions for `bash`, `elvish`, `fish`, `powershell`, and `zsh`.

## Installation (Dev Build)

1. Clone the repository.
2. Build the LSP and CLI from the workspace:

```bash
cargo build --release -p ytl-lsp
cargo build --release -p ytl-cli-config
```

The CLI binary is `target/release/ytl` (`ytl.exe` on Windows). Prebuilt copies of `ytl` and `ytl-lsp` are also available in `bin/`.

3. Open the repository root in VS Code and press `F5` to launch the Extension Development Host.

## Roadmap

- [x] **v0.5:** CLI compiler — Convert YTL to JSON/YAML
- [ ] **v0.6:** CLI compiler — Convert YTL to TOML / Lua tables.
- [ ] **v0.7:** CLI compiler — Convert YTL to MessagePack / NDJSON.

## License

Apache License 2.0
