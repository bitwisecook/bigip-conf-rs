# bigip-conf-rs

Rust libraries for reading, modelling and managing BIG-IP configuration offline.

| Crate | Responsibility |
| --- | --- |
| `tcl-bigip` | Configuration validation, redaction, transformation and tmsh emission, with compatible re-exports for parsing and graph analysis |
| `tcl-bigip-io` | Configuration file and directory loading, UCS extraction and archive handling, including supported QKView config layouts |
| `tcl-f5mku` | SecureVault master-key envelope handling |

The typed object model, config parser, object reference graph and profile
stack resolution come from [bigip-conf-tree-rs](https://github.com/bitwisecook/bigip-conf-tree-rs).
The libraries use Tcl's lexer, registry and analysis from [tcl-lsp](https://github.com/bitwisecook/tcl-lsp).
[bigip-control-rs](https://github.com/bitwisecook/bigip-control-rs) uses the same configuration model for live appliance workflows.

The dependency bootstrap checks out the pinned tree library alongside this
repository. Run the tests against local fixtures.

```sh
bash scripts/dev/sync-bigip-conf-tree-rs.sh
cargo test --locked --workspace --all-features
```

The project is licensed under [MIT](LICENSE).
