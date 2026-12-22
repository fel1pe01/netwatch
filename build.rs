// Rebuild when a migration is added or changed: `sqlx::migrate!` embeds the
// files of `migrations/` into the binary at compile time.
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
