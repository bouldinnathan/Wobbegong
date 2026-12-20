# Upstream license texts for rc-zip

The Cargo archives below declare `Apache-2.0 OR MIT` and omit the two
license files from the repository root. Their `.cargo_vcs_info.json`
files identify these upstream revisions. Both contain the same two Git
blobs. The files in this folder are byte-for-byte copies.

| Registry package | Upstream texts at the recorded revision |
| --- | --- |
| [rc-zip 5.4.1](https://crates.io/crates/rc-zip/5.4.1) | [Apache](https://github.com/bearcove/rc-zip/blob/373fa9bbbdef30d006e2b025e5be8c8ea1bc49dd/LICENSE-APACHE) and [MIT](https://github.com/bearcove/rc-zip/blob/373fa9bbbdef30d006e2b025e5be8c8ea1bc49dd/LICENSE-MIT) |
| [rc-zip-sync 4.4.2](https://crates.io/crates/rc-zip-sync/4.4.2) | [Apache](https://github.com/bearcove/rc-zip/blob/f46af6f1dec292ec9570fc74079ce0a9b99359f6/LICENSE-APACHE) and [MIT](https://github.com/bearcove/rc-zip/blob/f46af6f1dec292ec9570fc74079ce0a9b99359f6/LICENSE-MIT) |

The [package notice generator](../../scripts/package_sbom.py) checks the
registry package, declared license, repository, revision, source directory
and SHA-256 of both texts before including them. Builds do not download
license files. On a dependency update, inspect the new Cargo archive and
recorded upstream revision before extending this mapping. These notices
apply only to the listed dependencies.
