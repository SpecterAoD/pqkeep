"""Rule tests for scripts/secret_timing.py (#640): what counts as reported, expected or inconclusive."""
import script_path  # noqa: F401  (makes scripts/ importable)
import unittest

from secret_timing import Code, control_failed, judge

CODE = Code("""
0000000000001000 <anchor>:
    1000:\tret
0000000000002000 <work>:
    2000:\tcmp    %eax,%ebx
    2002:\tjb     2010 <work+0x10>
    2004:\tje     2008 <work+0x8>
    2006:\tadd    %eax,%ebx
    2008:\tret
    2010:\tlea    0x1(%rip),%rdi
    2017:\tcall   3000 <core::panicking::panic_const>
0000000000004000 <arm>:
    4000:\tb.cc\t4010 <arm+0x10>  // b.lo
    4004:\tcbz\tx0, 4008 <arm+0x8>
    4008:\tret
    4010:\tbl\t5000 <core::panicking::panic_const>
""", "anchor")
JUMP, USE = "Conditional jump or move depends on uninitialised value(s)", "Use of uninitialised value of size 8"


def log(*reports, case="x25519", extra=""):
    """Output of a finished run, loaded 0x400000 above the addresses in the file."""
    text = "anchor 0x401000\n" + extra
    for message, address, *frames in reports:
        first, *rest = frames
        text += f"==7== {message}\n==7==    at {address + 0x400000:#X}: {first}\n".replace("0X", "0x")
        text += "".join(f"==7==    by 0x40FFFF: {frame}\n" for frame in rest) + "==7== \n"
    return text + f"done {case}\n"


class JudgeTests(unittest.TestCase):
    def result(self, output, case="x25519"):
        return judge(case, output, CODE)[0]

    def test_a_branch_or_an_address_is_reported(self):
        for message, address in ((JUMP, 0x2004), (USE, 0x2006), (JUMP, 0x4004)):
            self.assertEqual("reported", self.result(log((message, address, "work (work.rs:1)"))))

    def test_a_branch_to_a_panic_is_not(self):
        for address in (0x2002, 0x4000):
            self.assertEqual("not reported under these conditions", self.result(log((JUMP, address, "work (work.rs:1)"))))

    def test_an_address_is_never_a_branch_to_a_panic(self):
        self.assertEqual("reported", self.result(log((USE, 0x2002, "work (work.rs:1)"))))

    def test_nothing_reported_needs_a_tracked_secret(self):
        self.assertEqual("inconclusive (secret not tracked)", self.result(log()))
        self.assertEqual("not reported under these conditions", self.result(log(extra="tracked\n")))

    def test_an_unfinished_run_is_inconclusive(self):
        self.assertIn("did not finish", self.result(log(extra="tracked\n").replace("done", "gone")))

    def test_expected_only_in_its_case_and_place(self):
        kw = (JUMP, 0x2004, "unwrap_key_trusted<aes::Aes256> (src/kw.rs:159)")
        self.assertEqual("only expected reports", self.result(log(kw, case="aes-kw-unwrap"), "aes-kw-unwrap"))
        self.assertEqual("reported", self.result(log(kw)))
        # The same instruction, once in an expected and once in another place.
        inner = (JUMP, 0x2004, "round (aes.rs:1)", "unwrap_key_trusted<aes::Aes256> (src/kw.rs:120)")
        self.assertEqual("reported", self.result(log(kw, inner, case="aes-kw-unwrap"), "aes-kw-unwrap"))

    def test_decryption_is_not_hidden_behind_the_packet_reader(self):
        reader = "copy_literal (pgp_literal.rs:25)"
        case = "run-pgp-decrypt"
        self.assertEqual("only expected reports", self.result(log((JUMP, 0x2004, "header (header.rs:38)", reader), case=case), case))
        cipher = (JUMP, 0x2004, "round (aes.rs:1)", "decrypt_in_place (aead.rs:179)", reader)
        self.assertEqual("reported", self.result(log(cipher, case=case), case))

    def test_controls(self):
        self.assertFalse(control_failed("control-branch-leaks", "reported"))
        self.assertTrue(control_failed("control-branch-leaks", "not reported under these conditions"))
        self.assertTrue(control_failed("control-clean", "reported"))
        self.assertFalse(control_failed("x25519", "reported"))


if __name__ == "__main__":
    unittest.main()
