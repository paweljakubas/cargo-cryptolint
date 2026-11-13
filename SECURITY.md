# Security Policy

`cargo-cryptolint` is a security tool, so its own behavior must be conservative.

## Reporting a vulnerability

If you discover a security issue in `cargo-cryptolint` itself, please open a
public issue or — if you already have a fix — create a clone, branch, and pull
request. Include:

- the affected version or commit,
- a minimal reproduction,
- an impact assessment,
- the proposed fix or mitigation, if any.

We prefer transparent, asynchronous coordination through issues and pull
requests rather than private disclosure.

## Threat model

### What the tool is intended to do

`cargo-cryptolint` is a static analyzer that reads Rust source files and
`Cargo.lock` from a project the user chooses to scan. It reports cryptographic
policy violations in that project. It is **not** a sandbox, fuzzer, or runtime
monitor.

### In-scope risks

- **Malicious or malformed source input**: a project being scanned may contain
  files crafted to consume excessive memory or CPU during parsing/rule matching.
- **Malicious project path**: running the tool against an untrusted directory may
  cause it to read unexpected files inside that directory tree.
- **Sensitive data in output**: the tool may quote source snippets that contain
  hardcoded secrets or other sensitive material in its reports.

### Mitigations

- The scanner does **not** execute the code it analyzes, `build.rs` scripts, or
  compiled artifacts.
- Directory traversal follows `cargo metadata` results and `.gitignore` rules;
  symlinks are not followed.
- Rule engine panics are treated as bugs and should be reported.
- Source snippets are printed verbatim in diagnostics and reports; users should
  treat report artifacts as sensitive if the scanned code contains secrets.

### External processes and network

- The core scanner performs **no network access**.
- Optional AI-assisted features (`--ai-fix`, `--ai-explain`) call the configured
  HTTP endpoint (e.g., Ollama, OpenAI, or another OpenAI-compatible service).
  Those calls are opt-in and send rule context and source snippets to the
  configured provider.
- The scanner invokes `cargo metadata --no-deps` to discover workspace members
  and dependencies, and `git` when `--pre-commit` or audit-package metadata is
  used. These subprocesses operate on the scanned project only.

### Out of scope

- Vulnerabilities in the code being analyzed are the intended output of the
  tool, not vulnerabilities in the tool itself.
- Supply-chain compromises that alter the tool's own dependencies or build
  environment are handled by the usual Rust/cargo trust model, not by this
  scanner.
- The tool does not currently enforce a maximum file size; scanning a project
  with multi-gigabyte source files is not recommended.
