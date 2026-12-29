# bigip-conf-rs

Rust libraries for reading, modelling and managing BIG-IP configuration offline.

| Crate | Responsibility |
| --- | --- |
| `bigip-conf` | Configuration validation, redaction, transformation and tmsh emission, with compatible re-exports for parsing and graph analysis |
| `bigip-f5mku` | SecureVault master-key envelope handling |

The typed object model, config parser, object reference graph, profile
stack resolution come from [bigip-conf-tree-rs](https://github.com/bitwisecook/bigip-conf-tree-rs).
With `archive-input`, `bigip-conf::input::load_paths` loads and parses files, stdin, and UCS archives using [bigip-archive-rs](https://github.com/bitwisecook/bigip-archive-rs).
The libraries use Tcl's lexer, registry and analysis from [tcl-lsp](https://github.com/bitwisecook/tcl-lsp).
[bigip-control-rs](https://github.com/bitwisecook/bigip-control-rs) uses the same configuration model for live appliance workflows.

The dependency bootstrap checks out the pinned tree and archive libraries alongside this
repository. Run the tests against local fixtures.

```sh
bash scripts/dev/sync-bigip-conf-tree-rs.sh
cargo test --locked --workspace --all-features
```

## Which tag to use

Use `bigip-shared-object-v5.5`, `bigip-shared-object-v6.2` or a newer commit of
`main`. Earlier tags can miss objects after code with a quotation mark alone, and
so leave their secrets in shared text. Do not use `bigip-shared-object-v5.4`, which
has only a part of the correction.

`bigip-shared-object-v6.2` has more than the correction. It opens archives of up to
2 GiB, and `view_text::full_text` writes every value and every list of parts for a
comparison.

The project is licensed under [MIT](LICENSE).
