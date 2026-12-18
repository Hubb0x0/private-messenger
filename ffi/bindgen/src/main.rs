//! Générateur des liaisons (`cargo run -p pm-ffi-bindgen -- generate --library <libpm_ffi> --language
//! kotlin|swift --out-dir <dossier>`). Outil de développement : il lit la bibliothèque compilée et écrit
//! du code source, sans accès réseau.

fn main() {
    uniffi::uniffi_bindgen_main()
}
