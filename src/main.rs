//! wbird: a COA (course-of-action) generator over Amban's fact store.
//! wbird never re-scans anything itself — it only reads Amban's existing SQLite fact store.
mod graph;
mod backends;
mod coa;
mod tui;

fn main() {
    println!("wbird: scaffold only, nothing wired to a CLI yet.");
}
