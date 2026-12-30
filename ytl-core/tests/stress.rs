//! Single entry point for every isolated stress/fuzz test of `ytl-core`.
//!
//! Module files live in `tests/stress/` together with the `.ytl` fixtures so
//! the whole suite can be moved or handed to other developers without touching
//! production modules.

#[path = "stress/ssrf_stress.rs"]
mod ssrf_stress;

#[path = "stress/ssrf_and_url_bypasses.rs"]
mod ssrf_and_url_bypasses;

#[path = "stress/ytl_format_stress.rs"]
mod ytl_format_stress;
