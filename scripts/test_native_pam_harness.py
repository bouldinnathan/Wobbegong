"""Synthetic parser/copy/owned-child tests; no PAM or namespace execution."""
from pathlib import Path
import os
import io
import stat
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stdout

from scripts import run_native_pam_tests as runner


class NativePamHarnessTests(unittest.TestCase):
    def test_help_and_ambiguous_cli_never_spawn_or_stage(self):
        with mock.patch.object(runner, "run") as run, mock.patch.object(runner, "namespace_child") as child:
            with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as outcome:
                runner.main(["--help"])
            self.assertEqual(outcome.exception.code, 0)
            with self.assertRaises(ValueError):
                runner.main([])
            with self.assertRaises(ValueError):
                runner.main(["--test-binary", "/missing", "--namespace-child", "/x", "1", "u", "m", "p", "n"])
            run.assert_not_called()
            child.assert_not_called()

    def test_mapping_is_one_nonhost_root_only(self):
        self.assertTrue(runner.mapping(" 0 1000 1\n", 1000))
        for value, outside in [("0 0 1", 0), ("0 1000 2", 1000), ("1 1000 1", 1000),
                               ("0 1000 1\n1 1001 1", 1000), ("0 1001 1", 1000)]:
            self.assertFalse(runner.mapping(value, outside))

    def test_library_parser_is_exact_bounded_and_refuses_unresolved_inputs(self):
        value = b"linux-vdso.so.1 (0x123)\nlibpam.so.0 => /usr/lib/libpam.so.0 (0x456)\n/lib64/ld-linux.so.2 (0x789)\n"
        self.assertEqual(runner.libraries(value), [Path("/usr/lib/libpam.so.0"), Path("/lib64/ld-linux.so.2")])
        self.assertEqual(runner.libraries(b"/lib64/ld-linux.so.2 => /usr/lib64/ld-linux.so.2 (0x123)\n"),
                         [Path("/usr/lib64/ld-linux.so.2"), Path("/lib64/ld-linux.so.2")])
        for bad in [b"", b"not a dynamic executable\n", b"libpam => not found\n", b"/tmp/lib.so (0x12)\n",
                    b"/lib/../etc/file (0x12)\n", value + b"/usr/lib/libpam.so.0 (0x123)\n", b"\xff"]:
            with self.assertRaises(ValueError):
                runner.libraries(bad)
        many = b"".join(f"/usr/lib/lib{i}.so (0x123)\n".encode() for i in range(65))
        with self.assertRaises(ValueError):
            runner.libraries(many)

    def test_copy_rejects_symlinks_writable_empty_large_and_existing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "source"
            source.write_bytes(b"public fixture")
            source.chmod(0o600)
            target = root / "target"
            self.assertEqual(runner.copy_regular(source, target, 0o500, public=False), 14)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o500)
            with self.assertRaises(FileExistsError):
                runner.copy_regular(source, target, 0o500, public=False)
            link = root / "link"
            link.symlink_to(source)
            with self.assertRaises(OSError):
                runner.copy_regular(link, root / "no", 0o500, public=False)
            for data, mode, limit in [(b"", 0o600, 16), (b"x", 0o622, 16), (b"xx", 0o600, 1)]:
                source.write_bytes(data)
                source.chmod(mode)
                with mock.patch.object(runner, "FILE_LIMIT", limit), self.assertRaises(ValueError):
                    runner.copy_regular(source, root / "no", 0o500, public=False)
                self.assertFalse((root / "no").exists())

    def test_copy_allows_explicit_larger_per_file_bound_but_never_exceeds_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, target = root / "large-source", root / "large-target"
            source.write_bytes(b"x" * 33)
            source.chmod(0o600)
            with mock.patch.object(runner, "FILE_LIMIT", 16), \
                 mock.patch.object(runner, "TOTAL_LIMIT", 64):
                self.assertEqual(runner.copy_regular(source, target, 0o500,
                                                     public=False, max_bytes=33), 33)
                self.assertEqual(target.stat().st_size, 33)
                with self.assertRaises(ValueError):
                    runner.copy_regular(source, root / "too-large", 0o500,
                                        public=False, max_bytes=32)
                with self.assertRaises(ValueError):
                    runner.copy_regular(source, root / "over-total", 0o500,
                                        public=False, max_bytes=65)

    def test_child_context_refuses_before_mount_when_not_private_pid_one(self):
        with mock.patch.object(runner.os, "getpid", return_value=10), mock.patch.object(runner, "capture") as capture:
            with self.assertRaises(ValueError):
                runner.namespace_child(Path("/not-used"), 1000, ["a"] * 4)
            capture.assert_not_called()

    def test_capture_success_nonzero_aggregate_cap_and_deadline_reap_owned_children(self):
        commands = [("print('public fixture')", 1, None),
                    ("raise SystemExit(7)", 1, ValueError),
                    ("import time; print('x' * 20, flush=True); time.sleep(0.03); print('x' * 20, flush=True)", 1, ValueError),
                    ("import os,time; child=os.fork(); time.sleep(5) if child == 0 else os._exit(0)", 0.1, ValueError),
                    ("import time; time.sleep(5)", 0.1, ValueError)]
        children = []
        original = runner.subprocess.Popen

        def record(*args, **kwargs):
            child = original(*args, **kwargs)
            children.append(child)
            return child

        with mock.patch.object(runner.subprocess, "Popen", side_effect=record):
            for index, (code, seconds, error) in enumerate(commands):
                with mock.patch.object(runner, "OUTPUT_LIMIT", 32):
                    if error:
                        with self.assertRaises(error):
                            runner.capture([sys.executable, "-c", code], seconds)
                    else:
                        self.assertEqual(runner.capture([sys.executable, "-c", code], seconds), b"public fixture\n")
                self.assertIsNotNone(children[index].returncode)
                self.assertTrue(children[index].stdout.closed)


if __name__ == "__main__":
    unittest.main()
