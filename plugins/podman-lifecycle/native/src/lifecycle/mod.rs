//! Native Podman 5.7 lifecycle profile. The read-only capture route remains a
//! separate installation and dispatch path.
mod adapter;
pub(crate) mod json;
mod podman;

pub use adapter::execute;

#[cfg(test)]
mod tests;
