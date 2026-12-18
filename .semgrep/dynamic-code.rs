// Fixtures de la règle D12 (jamais compilées).
fn bad() {
    // ruleid: no-dynamic-code-rust
    let lib = unsafe { libloading::Library::new("plugin.so") };
    // ruleid: no-dynamic-code-rust
    let h = unsafe { dlopen(path, 0) };
    // ruleid: no-dynamic-code-rust
    std::process::Command::new("sh");
}

fn good() {
    // ok: no-dynamic-code-rust
    let command = Command { code: 1 };
    // ok: no-dynamic-code-rust
    let loaded = store.load_session(&address);
}
