mod benchmark;
mod classify;
mod detection;
mod errors;
mod model;
mod report;
#[cfg(test)]
mod tests;

pub use benchmark::benchmark;
pub(crate) use classify::{
    classify_files_pure, select_explicit_components_pure, validate_relative_file_path,
};
pub use detection::detect;
pub(crate) use detection::detect_with_access;
pub use errors::ScopeError;
pub use model::{ScopeMode, ScopeResult};
