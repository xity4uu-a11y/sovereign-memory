pub mod ai_qa;
pub mod bench;
pub mod capture;
pub mod crypto;
pub mod index;
pub mod ingestors;
pub mod models;
pub mod plugins;
pub mod privacy;
pub mod server;
pub mod vault;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
