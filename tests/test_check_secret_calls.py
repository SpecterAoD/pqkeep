"""Rule tests for scripts/check_secret_calls.py, including the real crates."""
import script_path  # noqa: F401  (makes scripts/ importable)
import unittest

from check_secret_calls import ROOT, check, check_file


def errors(source, crate="pqkeep-age", crates=("age",)):
    return check_file(crate, "new.rs", source, set(crates))[0]


class SecretCallTests(unittest.TestCase):
    def test_real_crates_pass(self):
        self.assertEqual([], check(ROOT))

    def test_call_outside_run_fails(self):
        for body in ("age::seed(s)", "::age::seed(s)", "let f = || age::seed(s); f()", "guarded::run(L, || 1); age::seed(s)"):
            self.assertTrue(errors(f"fn f(s: &[u8]) {{ {body} }}"), body)

    def test_call_inside_run_passes(self):
        for call in ("secretrun::run(L, ", "guarded::run(guarded::FORMAT, ", "protected(", "crate::age_key::locked(",
                     "seal_in_run(p, "):
            self.assertEqual([], errors(f"fn f(s: &[u8]) {{ {call}|| {{ age::seed(s) }}) }}"), call)

    def test_arguments_evaluated_before_run_fail(self):
        for args in ("{ let _ = age::seed(s); || true }", "age::seed(s), || true", "|| true, age::seed(s)",
                     "|a, b| true, age::seed(s)", "age::seed", "protected(|| 1), age::seed(s)"):
            self.assertTrue(errors(f"fn f(s: &[u8]) {{ locked({args}) }}"), args)
        for args in ("|a, b| age::seed(a, b), 1", "move || { x(1, 2); age::seed(s) }", "L, || match age::seed(s) { _ => 1 }"):
            self.assertEqual([], errors(f"fn f(s: &[u8]) {{ locked({args}) }}"), args)

    def test_generic_arguments_do_not_separate_arguments(self):
        for body in ("helper::<u8, age::Key>(s).is_ok()", "<X<u8, age::Key>>::new(s)", "f::<fn() -> u8, age::Key>(s)"):
            self.assertEqual([], errors(f"fn f(s: &[u8]) {{ locked(|| {body}) }}"), body)
        for args in ("|| x::<A, B>(s), age::seed(s)", "|| a < b, age::seed(s)", "|| a << b, age::seed(s) > c", "|| 1, x::<A, age::Key>(s)"):
            self.assertTrue(errors(f"fn f(s: &[u8]) {{ locked({args}) }}"), args)

    def test_functions_for_inside_only_are_not_renamed(self):
        for use in ("crate::age_key::identity as make", "crate::age_key::{recipient, identity as make}"):
            self.assertTrue(errors(f"use {use};\nfn f() {{ make(s) }}"), use)
        self.assertEqual([], errors("use crate::age_key::{identity, recipient as r};\nfn f() { r(s) }"))

    def test_imported_names_are_found(self):
        for use in ("age::Key", "age::{Io, x::{Key, Y}}", "age::x::{\n    Other as Key,\n}", "::age::Key"):
            self.assertTrue(errors(f"use {use};\nfn f() {{ Key::new() }}"), use)
        self.assertTrue(errors("use age::x::{self, Y};\nfn f() { x::new() }"))
        self.assertTrue(errors("use age as other;\nfn f() { other::new() }"))
        self.assertTrue(errors("use age::*;"))

    def test_indirect_names_are_found(self):
        for items in ("use age::pq; use pq::Identity as Key;", "use pq::Key; use age::pq;", "use age::pq; use self::pq::Key;",
                      "use {std::fmt, age::Key};", "type Key = age::pq::Identity;", "use age::pq; type Key<'a> = pq::Identity;"):
            self.assertTrue(errors(f"{items}\nfn f() {{ Key::new() }}"), items)

    def test_hidden_providers_fail(self):
        for item in ("pub use age::Key;", "pub(crate) use age::{x, y};", "extern crate age as other;", "pub(crate) type Key = age::pq::Key;",
                     "use age::pq;\npub type Key<'a> = Option<pq::Key<'a>>;",
                     "use age::pq; pub(crate) use self::pq::Key;", "use age::pq; pub use {self::pq::{Io, Key as K}, std::fmt};"):
            self.assertTrue(errors(item), item)
        self.assertEqual([], errors("pub use crate::age_key::Key;\npub type A = u8;\ntype Key = age::Key;"))

    def test_spelling_of_calls_to_inside_only_functions(self):
        for call in ("identity /* derive */ (s)", "identity\n(s)", "identity::<T>(s)"):
            self.assertTrue(errors(f"fn f() {{ {call} }}"), call)

    def test_names_of_other_origin_pass(self):
        self.assertEqual([], errors("use crate::age_key::Key;\nfn f() { Key::new(); my::age::x(); }"))

    def test_comments_and_strings_do_not_count(self):
        self.assertEqual([], errors('fn f<\'a>(x: &\'a u8) { /* age::x() */ g("age::x(", \'"\'); // age::x()\n }'))
        self.assertTrue(errors('fn f() { g("guarded::run("); age::x() }'))

    def test_similar_names_are_not_run(self):
        for call in ("unprotected(", "x.protected(", "other::run(", "self.locked(", "other::locked(", "other::protected(",
                     "other::guarded::run(", "crate::other::locked("):
            self.assertTrue(errors(f"fn f() {{ {call}|| age::x()) }}"), call)

    def test_other_meanings_of_the_run_names_fail(self):
        for item in ("fn locked(f: impl FnOnce()) { f() }", "mod guarded { }\nfn f() { guarded::run(L, || 1) }", "use crate::other::locked;", "use other::call as protected;",
                     "use other as secretrun;", "fn f() { let locked = |g| g(); locked(|| 1) }", "fn f(protected: impl Fn(u8)) { protected(1) }"):
            self.assertTrue(errors(item), item)
        self.assertEqual([], errors("use crate::age_key::locked;\nuse pqkeep_container::crypto::{guarded, guarded::protected};"))
        self.assertEqual([], errors("fn f(protected: &[u8]) { let locked = protected.len(); }"))

    def test_functions_for_inside_only_are_called_inside_and_not_public(self):
        self.assertEqual([], errors("pub(crate) fn identity() { age::x() }\nfn f() { protected(|| identity()) }"))
        self.assertTrue(errors("fn f() { crate::age_key::identity(s) }"))
        self.assertTrue(errors("pub fn identity() { age::x() }"))

    def test_methods_do_not_count_as_functions_for_inside_only(self):
        for receiver in ("&self", "self", "mut self", "&mut self", "&'a self", "self: Box<Self>"):
            self.assertTrue(errors(f"impl Key {{ fn identity<'a>({receiver}, s: &[u8]) {{ age::x(s) }} }}"), receiver)
        self.assertEqual([], errors("impl Key { fn identity(s: &[u8]) { age::x(s, self::y) } }"))
        self.assertTrue(errors("fn f() { Key::identity(s) }"))

    def test_array_types_in_signatures(self):
        for signature in ("x: [u8; 4]) -> [u8; 2]", "x: &[[u8; 32]; 2])", "x: [[[u8; 1]; 2]; 3]) -> Option<[[u8; 1]; 2]>",
                          "x: u8) -> A<{ N }>", "x: u8) -> A<u8, { N }>",
                          "x: u8) -> A<u8, { N }, u16>"):
            self.assertTrue(errors(f"fn f({signature} {{ age::x() }}"), signature)
        self.assertEqual([], errors("trait T { fn f(x: [[u8; 1]; 2]); }"))

    def test_code_outside_functions(self):
        for item in ("macro_rules! m { ($s:expr) => { age::seed($s) }; }", "macro_rules! m { ($n:ident) => { fn $n() { age::x() } }; }",
                     "macro_rules! m { ($n:ident) => { fn g() { age::x() } }; }", "macro_rules! m { () => { identity(s) }; }",
                     "static X: Lazy<u8> = Lazy::new(|| age::x());", "const X: fn() = age::x;",
                     "static X: Lazy<u8> = Lazy::new(|| { let s = [0; 32]; age::seed(&s); });",
                     "static X: Lazy<[u8; 1]> = Lazy::new(|| { age::x(); [0] });", "const X: [[u8; 1]; 2] = age::x();"):
            self.assertTrue(errors(item), item)
        self.assertEqual([], errors("macro_rules! m { ($s:expr) => { protected(|| age::seed($s)) }; }\nconst X: usize = 1;"))


if __name__ == "__main__":
    unittest.main()
