//! DE: Bestehenden Linux-Einstieg/Testnamen beim gemeinsamen Walker erhalten.
//! EN: Preserve the existing Linux entry/test names with the shared walker.
pub(super) use super::walk_native::collect_tree;

#[cfg(test)]
#[path = "walk_linux_tests.rs"]
mod tests;
