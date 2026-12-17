---
"@germ-network/two-mls-pq": minor
---

The xcframework is now static and its iOS device slice carries arm64e alongside arm64. `scripts/buildIosDynamic.sh` is renamed `scripts/buildXCFramework.sh`. It packages the Rust staticlib as static `.framework` bundles, and builds the arm64e slice with a pinned nightly and `-Zbuild-std`. Each binary that imports TwoMLSPQ now links its own copy, and no other Rust staticlib may be linked alongside it. The simulator slice is arm64 only (x86_64 is dropped). The FFI surface is unchanged. The mls-rs pin moves to `a1ee734`, which maps the arm64e targets in the CryptoKit bridge build script.
