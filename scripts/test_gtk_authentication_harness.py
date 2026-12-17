"""Synthetic runner boundaries; these tests never start GTK, PAM or namespaces."""
import io
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock
from scripts import run_gtk_authentication_tests as runner


class GtkAuthenticationHarnessTests(unittest.TestCase):
    def test_contact_settings_use_trusted_public_copy_and_account_bytes(self):
        source = Path("/usr/share/glib-2.0/schemas/gschemas.compiled")
        with mock.patch.object(Path, "stat", return_value=mock.Mock(st_size=123)), \
             mock.patch.object(runner.pam, "copy_regular", return_value=123) as copy:
            self.assertEqual(runner.stage_contact_settings(Path("/owned"), 100), 223)
            copy.assert_called_once_with(source, Path("/owned") / source.relative_to("/"),
                                         0o444, public=True)

    def test_contact_settings_refuse_invalid_size_budget_and_copy_drift(self):
        for size, total in ((0, 0), (runner.pam.FILE_LIMIT + 1, 0),
                            (123, runner.GTK_TOTAL_LIMIT - 122), (123, -1)):
            with self.subTest(size=size, total=total), \
                 mock.patch.object(Path, "stat", return_value=mock.Mock(st_size=size)), \
                 mock.patch.object(runner.pam, "copy_regular") as copy:
                with self.assertRaises(ValueError):
                    runner.stage_contact_settings(Path("/owned"), total)
                copy.assert_not_called()
        with mock.patch.object(Path, "stat", return_value=mock.Mock(st_size=123)), \
             mock.patch.object(runner.pam, "copy_regular", return_value=124):
            with self.assertRaises(ValueError):
                runner.stage_contact_settings(Path("/owned"), 0)

    def test_native_candidate_staging_has_a_specific_file_cap_and_shared_total_cap(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "root"
            binary, worker, helper, native, peer, font = (
                base / name for name in ("test", "worker", "helper", "native", "peer", "font"))
            for path in (binary, worker, helper, peer, font):
                path.write_bytes(b"fixture")
            native.write_bytes(b"")
            with native.open("r+b") as stream:
                stream.truncate(167_223_736)

            def capture(command, _seconds):
                if command[0] == "/usr/bin/gcc":
                    Path(command[command.index("-o") + 1]).write_bytes(b"module")
                return b""

            copied = []

            def copy_regular(source, _target, _mode, **kwargs):
                copied.append((source, kwargs))
                return source.stat().st_size

            with mock.patch.object(runner.pam, "capture", side_effect=capture), \
                 mock.patch.object(runner, "libraries", return_value=set()), \
                 mock.patch.object(runner, "fixture_font", return_value=font), \
                 mock.patch.object(runner.pam, "copy_regular", side_effect=copy_regular):
                runner.stage_files(root, binary, worker, helper, native=native, peer=peer)

            native_copy = next(kwargs for source, kwargs in copied if source == native)
            self.assertEqual(native_copy["max_bytes"], runner.NATIVE_TEST_BINARY_LIMIT)
            self.assertGreater(runner.NATIVE_TEST_BINARY_LIMIT, runner.pam.FILE_LIMIT)
            self.assertLessEqual(native.stat().st_size, runner.NATIVE_TEST_BINARY_LIMIT)
            bounded_binaries = {binary, worker, helper, peer, Path("/usr/bin/dbus-daemon")}
            for source, kwargs in copied:
                if source in bounded_binaries:
                    self.assertEqual(kwargs["max_bytes"], runner.pam.FILE_LIMIT)
            self.assertLessEqual(sum(source.stat().st_size for source, _ in copied)
                                 + (root / "usr/lib/security/pam_unix.so").stat().st_size,
                                 runner.GTK_TOTAL_LIMIT)

    def test_stage_files_refuses_fixture_closure_above_aggregate_limit(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            root = base / "root"
            binary, worker, helper, prompt, host, contact, native, peer = (
                base / name for name in
                ("test", "worker", "helper", "prompt", "host", "contact", "native", "peer"))
            for path in (binary, worker, helper, prompt, host, contact, peer):
                with path.open("wb") as stream:
                    stream.truncate(runner.pam.FILE_LIMIT)
            with native.open("wb") as stream:
                stream.truncate(runner.NATIVE_TEST_BINARY_LIMIT)
            requested = (binary.stat().st_size + worker.stat().st_size + 2 * helper.stat().st_size
                         + prompt.stat().st_size + host.stat().st_size + contact.stat().st_size
                         + native.stat().st_size + peer.stat().st_size)
            self.assertGreater(requested, runner.GTK_TOTAL_LIMIT)

            def capture(command, _seconds):
                if command[0] == "/usr/bin/gcc":
                    Path(command[command.index("-o") + 1]).write_bytes(b"module")
                return b""

            copied = []

            def copy_regular(source, _target, _mode, **_kwargs):
                copied.append(source)
                return source.stat().st_size

            with mock.patch.object(runner.pam, "capture", side_effect=capture), \
                 mock.patch.object(runner, "libraries", return_value=set()), \
                 mock.patch.object(runner.pam, "copy_regular", side_effect=copy_regular):
                with self.assertRaises(ValueError):
                    runner.stage_files(root, binary, worker, helper, prompt, native, peer,
                                       host=host, contact_prompt=contact)

            self.assertNotIn(native, copied)
            self.assertLessEqual(sum(path.stat().st_size for path in copied), runner.GTK_TOTAL_LIMIT)

    def test_contact_settings_propagate_missing_or_untrusted_source(self):
        with mock.patch.object(Path, "stat", side_effect=FileNotFoundError), \
             mock.patch.object(runner.pam, "copy_regular") as copy:
            with self.assertRaises(FileNotFoundError):
                runner.stage_contact_settings(Path("/owned"), 0)
            copy.assert_not_called()
        with mock.patch.object(Path, "stat", return_value=mock.Mock(st_size=123)), \
             mock.patch.object(runner.pam, "copy_regular", side_effect=ValueError):
            with self.assertRaises(ValueError):
                runner.stage_contact_settings(Path("/owned"), 0)

    def test_contact_campaign_requires_exact_prompt_and_peer_before_staging(self):
        build = (runner.pam.REPO / "target/debug").resolve()
        inputs = (build / "wobbegong-gtk-authentication-prompt-fixture",
                  build / "wobbegong-native-authentication-worker", build / "wobbegong-client-exec-evidence")
        native = build / "deps/wobbegong_secure_endpoint-0123456789abcdef"
        peer = build / "wobbegong-gtk-profile-peer-fixture"
        prompt = build / "wobbegong-gtk-contact-comparison-fixture"
        with mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            for case in runner.GTK_CONTACT_COMPOSITION_CASES:
                for wrong_prompt, wrong_peer, wrong_host in (
                    (None, peer, None), (inputs[0], peer, None),
                    (Path("/tmp") / prompt.name, peer, None),
                    (prompt, build / "wobbegong-client-unlock-context-peer-fixture", None),
                    (prompt, peer, build / "wobbegong-authentication-ceremony-host"),
                ):
                    with self.subTest(case=case, prompt=wrong_prompt, peer=wrong_peer), self.assertRaises(ValueError):
                        runner.run(*inputs, Path("/owned-prefix"), "counter-" + case,
                                   native=native, peer=wrong_peer, host=wrong_host, contact_prompt=wrong_prompt)
                with self.assertRaises(ValueError):
                    runner.run(*inputs, Path("/owned-prefix"), case,
                               native=native, peer=peer, contact_prompt=prompt)
            with self.assertRaises(ValueError):
                runner.run(*inputs, Path("/owned-prefix"), "counter-native-unlock-gtk",
                           native=native, peer=peer, contact_prompt=prompt)
            stage.assert_not_called()

    def test_contact_campaign_preserves_exact_counter_witness_and_new_bound(self):
        self.assertEqual(runner.GTK_CONTACT_COMPOSITION_CASES,
                         ("native-unlock-gtk-contact", "native-unlock-gtk-contact-cancel",
        "native-unlock-gtk-contact-expiry", "native-unlock-gtk-contact-source",
        "native-unlock-gtk-contact-display-stepped", "native-unlock-gtk-contact-send"))
        for native in runner.GTK_CONTACT_COMPOSITION_CASES:
            case = "counter-" + native
            self.assertIn(native, runner.GTK_COMPOSITION_CASES)
            self.assertIn(case, runner.COUNTER_CASES)
            self.assertNotIn(native, runner.CASES)
            error, calls, shown = self._run_mocked(self._native_output(counter=True), case=case)
            self.assertIsNone(error)
            self.assertEqual(calls[0].args[1], 105)
            self.assertIn("exact child cleanup passed", shown)
            for output in (b"contact-complete\n", b"contact-cancelled\n",
                           b"contact-send-complete\n",
                           b"contact-expired\n", b"contact-loss-ready\n", b"contact-display-retired\n",
                           runner.COUNTER_COMPLETE,
                           self._native_output(counter=True) * 2,
                           self._native_output(counter=True).replace(b"1 passed", b"0 passed"),
                           self._native_output(counter=True).replace(b"0 ignored", b"1 ignored")):
                with self.subTest(case=case, output=output):
                    error, _, shown = self._run_mocked(output, case=case)
                    self.assertIsInstance(error, ValueError)
                    self.assertEqual(shown, "")

    def test_distribution_font_lookup_keeps_existing_priority_and_requires_a_file(self):
        self.assertEqual(runner.FONT_PATHS, (
            Path("/usr/share/fonts/liberation/LiberationSans-Regular.ttf"),
            Path("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"),
        ))
        with tempfile.TemporaryDirectory() as temporary:
            first, second = Path(temporary) / "first.ttf", Path(temporary) / "second.ttf"
            with mock.patch.object(runner, "FONT_PATHS", (first, second)):
                with self.assertRaises(ValueError):
                    runner.fixture_font()
                second.write_bytes(b"synthetic font")
                self.assertEqual(runner.fixture_font(), second)
                first.write_bytes(b"synthetic font")
                self.assertEqual(runner.fixture_font(), first)

    def test_distribution_font_lookup_never_falls_back_after_other_io_errors(self):
        for error in (PermissionError("synthetic"), OSError("synthetic")):
            with self.subTest(error=type(error).__name__), \
                 mock.patch.object(Path, "lstat", side_effect=error) as observe:
                with self.assertRaises(type(error)):
                    runner.fixture_font()
                observe.assert_called_once()

    def test_present_invalid_font_still_fails_original_public_copy(self):
        for kind in ("dangling", "directory", "writable"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                first, second, target = root / "first.ttf", root / "second.ttf", root / "staged.ttf"
                second.write_bytes(b"synthetic font")
                if kind == "dangling":
                    first.symlink_to(root / "missing")
                elif kind == "directory":
                    first.mkdir()
                else:
                    first.write_bytes(b"synthetic font")
                    first.chmod(0o666)
                with mock.patch.object(runner, "FONT_PATHS", (first, second)):
                    self.assertEqual(runner.fixture_font(), first)
                    with self.assertRaises((OSError, ValueError)):
                        runner.pam.copy_regular(runner.fixture_font(), target, 0o444, public=True)
                self.assertFalse(target.exists())

    def test_supervised_abandonment_requires_exact_host_and_requester_before_staging(self):
        build = (runner.pam.REPO / "target/debug").resolve()
        inputs = (build / "wobbegong-gtk-authentication-prompt-fixture",
                  build / "wobbegong-native-authentication-worker", build / "wobbegong-client-exec-evidence")
        native = build / "deps/wobbegong_secure_endpoint-0123456789abcdef"
        peer = build / "wobbegong-client-supervised-abandonment-peer-fixture"
        host = build / "wobbegong-authentication-ceremony-host"
        self.assertEqual(runner.ABANDONMENT_COMPOSITION_CASES,
                         ("native-unlock-abandonment", "native-unlock-abandonment-cooldown"))
        with mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            for case in runner.ABANDONMENT_COMPOSITION_CASES:
                for wrong_host, wrong_peer in ((None, peer), (inputs[1], peer),
                        (host, build / "wobbegong-client-unlock-context-peer-fixture"),
                        (host, build / "wobbegong-gtk-profile-peer-fixture")):
                    with self.subTest(case=case, host=wrong_host, peer=wrong_peer), self.assertRaises(ValueError):
                        runner.run(*inputs, Path("/owned-prefix"), "counter-" + case,
                                   native=native, peer=wrong_peer, host=wrong_host)
            with self.assertRaises(ValueError):
                runner.run(*inputs, Path("/owned-prefix"), "counter-native-unlock",
                           native=native, peer=build / "wobbegong-client-unlock-context-peer-fixture", host=host)
            stage.assert_not_called()

    def test_supervised_abandonment_preserves_cleanup_and_exact_completion(self):
        for case in runner.ABANDONMENT_COMPOSITION_CASES:
            for options in ({"capture_error": subprocess.TimeoutExpired("synthetic", 105)},
                            {"capture_error": ValueError("synthetic")},
                            {"observation": object()}, {"stop_error": runner.window.FixtureError()}):
                with self.subTest(case=case, fault=tuple(options)):
                    error, _, shown = self._run_mocked(self._native_output(counter=True),
                        case="counter-" + case, **options)
                    self.assertIsNotNone(error)
                    self.assertEqual(shown, "")
            for output in (b"", runner.COUNTER_COMPLETE, self._native_output(counter=True) * 2,
                           self._native_output(counter=True).replace(b"1 passed", b"0 passed")):
                with self.subTest(case=case, invalid_output=output):
                    error, _, shown = self._run_mocked(output, case="counter-" + case)
                    self.assertIsInstance(error, ValueError)
                    self.assertEqual(shown, "")

    def test_abandonment_cases_require_single_direct_fixture_completion(self):
        self.assertEqual(len(runner.ABANDONMENT_CASES), 9)
        self.assertEqual(len(set(runner.CASES)), len(runner.CASES))
        for case in runner.ABANDONMENT_CASES:
            runner.validate_output(runner.COMPLETE, case)
            for output in (b"", runner.ENTRY_COMPLETE, runner.NATIVE_COMPLETE,
                           runner.COMPLETE * 2, b"ERROR\n" + runner.COMPLETE):
                with self.subTest(case=case, output=output), self.assertRaises(ValueError):
                    runner.validate_output(output, case)
        self.assertEqual(len(runner.ABANDONMENT_ENTRY_CASES), 4)
        for case in runner.ABANDONMENT_ENTRY_CASES:
            runner.validate_output(runner.ENTRY_COMPLETE, case)
            with self.assertRaises(ValueError):
                runner.validate_output(runner.COMPLETE, case)

    def test_owned_custody_uses_only_private_bus_and_filtered_environment(self):
        bus, service = mock.Mock(), mock.Mock()
        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(runner.custody, "_write_bus_config", return_value=Path("/synthetic/config")), \
             mock.patch.object(runner.custody, "_private_env", return_value={
                 "HOME": "/unrelated", "SECRET": "must-not-forward", "XDG_DATA_HOME": "/owned/data"}), \
             mock.patch.object(runner.subprocess, "Popen", side_effect=[bus, service]) as start, \
             mock.patch.object(runner.window, "_ready"), \
             mock.patch.object(runner.window, "_observe", return_value=None), \
             mock.patch.object(runner.window, "_stop") as stop, \
             mock.patch.object(runner.pam, "capture", return_value=b"(true,)\n") as query:
            stage = Path(temporary)
            self.assertEqual(runner.start_custody(stage), (bus, service))
            for call in start.call_args_list:
                environment = call.kwargs["env"]
                self.assertEqual(set(environment), {"XDG_DATA_HOME", "PATH", "DBUS_SESSION_BUS_ADDRESS"})
                self.assertEqual(environment["DBUS_SESSION_BUS_ADDRESS"], f"unix:path={stage / 'custody/bus'}")
                self.assertTrue(call.kwargs["close_fds"] and call.kwargs["start_new_session"])
            self.assertIn("--address", query.call_args.args[0])
            self.assertEqual(query.call_args.args[1], 1)
            stop.assert_not_called()

    def test_custody_startup_rechecks_deadline_and_owned_processes_after_reply(self):
        for fault in ("reply", "deadline", "service"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary, \
                 mock.patch.object(runner.custody, "_write_bus_config", return_value=Path("/synthetic/config")), \
                 mock.patch.object(runner.custody, "_private_env", return_value={}), \
                 mock.patch.object(runner.subprocess, "Popen", side_effect=[mock.sentinel.bus, mock.sentinel.service]), \
                 mock.patch.object(runner.window, "_ready"), \
                 mock.patch.object(runner.time, "monotonic", side_effect=[1, 2, 6 if fault == "deadline" else 3]), \
                 mock.patch.object(runner.window, "_observe", side_effect=[None, None, None, 1 if fault == "service" else None]), \
                 mock.patch.object(runner.window, "_stop") as stop, \
                 mock.patch.object(runner.pam, "capture", return_value=b"(true,)\nextra" if fault == "reply" else b"(true,)\n"):
                with self.assertRaises(ValueError):
                    runner.start_custody(Path(temporary))
                self.assertEqual(stop.call_args_list, [mock.call(mock.sentinel.service), mock.call(mock.sentinel.bus)])

    def test_custody_cleanup_attempts_bus_even_when_service_cleanup_fails(self):
        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(runner.custody, "_write_bus_config", return_value=Path("/synthetic/config")), \
             mock.patch.object(runner.custody, "_private_env", return_value={}), \
             mock.patch.object(runner.subprocess, "Popen", side_effect=[mock.sentinel.bus, mock.sentinel.service]), \
             mock.patch.object(runner.window, "_ready"), \
             mock.patch.object(runner.window, "_observe", return_value=None), \
             mock.patch.object(runner.pam, "capture", side_effect=ValueError("synthetic refusal")), \
             mock.patch.object(runner.window, "_stop", side_effect=[runner.window.FixtureError("synthetic cleanup"), None]) as stop:
            with self.assertRaises(runner.window.FixtureError):
                runner.start_custody(Path(temporary))
            self.assertEqual(stop.call_args_list, [mock.call(mock.sentinel.service), mock.call(mock.sentinel.bus)])

    def _run_mocked(self, output=runner.COMPLETE, *, capture_error=None, ready_error=None,
                    observation=None, stop_error=None, case="normal"):
        build = (runner.pam.REPO / "target/debug").resolve()
        child = mock.Mock()
        custody_bus, custody_service = mock.Mock(), mock.Mock()
        native = (build / "deps/wobbegong_secure_endpoint-0123456789abcdef"
                  if case in runner.NATIVE_CASES + runner.COUNTER_CASES else None)
        peer = build / "wobbegong-client-unlock-context-peer-fixture" if native is not None else None
        if case.removeprefix("counter-") in runner.GTK_COMPOSITION_CASES:
            peer = build / "wobbegong-gtk-profile-peer-fixture"
        host = None
        if case.removeprefix("counter-") in runner.ABANDONMENT_COMPOSITION_CASES + runner.RECOVERED_ABANDONMENT_COMPOSITION_CASES:
            peer = build / "wobbegong-client-supervised-abandonment-peer-fixture"
            host = build / "wobbegong-authentication-ceremony-host"
        if case.removeprefix("counter-") in runner.GTK_ABANDONMENT_COMPOSITION_CASES:
            host = build / "wobbegong-authentication-ceremony-host"
        contact_prompt = (build / "wobbegong-gtk-contact-comparison-fixture"
                          if case.removeprefix("counter-") in runner.GTK_CONTACT_COMPOSITION_CASES else None)
        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp", return_value=temporary), \
             mock.patch.object(runner, "stage_files") as stage_files, \
             mock.patch.object(runner, "start_custody", return_value=(custody_bus, custody_service)) as start_custody, \
             mock.patch.object(runner.os, "readlink", return_value="synthetic-namespace"), \
             mock.patch.object(runner.window, "_commands", return_value=(["owned-compositor"], {})), \
             mock.patch.object(runner.subprocess, "Popen", return_value=child), \
             mock.patch.object(runner.window, "_ready", side_effect=ready_error), \
             mock.patch.object(runner.pam, "capture", return_value=output, side_effect=capture_error) as capture, \
             mock.patch.object(runner.window, "_observe", return_value=observation), \
             mock.patch.object(runner.window, "_stop", side_effect=stop_error) as stop, \
             redirect_stdout(io.StringIO()) as displayed:
            error = None
            try:
                runner.run(build / "wobbegong-gtk-authentication-prompt-fixture",
                           build / "wobbegong-native-authentication-worker",
                           build / "wobbegong-client-exec-evidence", Path("/owned-prefix"), case,
                           native=native, peer=peer, host=host, contact_prompt=contact_prompt)
            except (ValueError, subprocess.SubprocessError, runner.window.FixtureError) as caught:
                error = caught
            self.assertEqual(stage_files.call_args.args[-1], peer)
            self.assertEqual(stage_files.call_args.kwargs.get("host"), host)
            self.assertEqual(stage_files.call_args.kwargs.get("contact_prompt"), contact_prompt)
            if case.removeprefix("counter-") in runner.COMPOSITION_CASES:
                self.assertEqual(stop.call_args_list, [mock.call(child), mock.call(custody_service), mock.call(custody_bus)])
                start_custody.assert_called_once()
            else:
                stop.assert_called_once_with(child)
                start_custody.assert_not_called()
            return error, capture.call_args_list, displayed.getvalue()

    def test_complete_mocked_case_still_owns_namespace_and_cleanup(self):
        error, calls, displayed = self._run_mocked()
        self.assertIsNone(error)
        self.assertIn("exact child cleanup passed", displayed)
        self.assertEqual(len(calls), 1)
        command, timeout = calls[0].args
        self.assertEqual(command[0], "/usr/bin/unshare")
        for flag in ("--user", "--mount", "--pid", "--net", "--kill-child", "--fork"):
            self.assertIn(flag, command)
        self.assertEqual(timeout, 25)

    def test_missing_duplicate_or_diagnostic_completion_is_not_acceptance(self):
        for output in (b"", runner.COMPLETE * 2, runner.COMPLETE + b"extra",
                       b"CRITICAL\n" + runner.COMPLETE, b"ERROR\n" + runner.COMPLETE,
                       b"assertion\n" + runner.COMPLETE, b"panicked\n" + runner.COMPLETE):
            with self.subTest(output=output):
                error, _, displayed = self._run_mocked(output)
                self.assertIsInstance(error, ValueError)
                self.assertEqual(displayed, "")

    def test_startup_and_capture_failures_still_stop_only_owned_compositor(self):
        for kwargs in ({"ready_error": runner.window.FixtureError("synthetic")},
                       {"capture_error": subprocess.TimeoutExpired("synthetic", 25)},
                       {"capture_error": ValueError("synthetic")},
                       {"observation": object()}):
            with self.subTest(fault=tuple(kwargs)):
                error, _, displayed = self._run_mocked(**kwargs)
                self.assertIsNotNone(error)
                self.assertEqual(displayed, "")

    def test_cleanup_failure_never_prints_success(self):
        error, _, displayed = self._run_mocked(stop_error=runner.window.FixtureError("synthetic"))
        self.assertIsInstance(error, runner.window.FixtureError)
        self.assertEqual(displayed, "")

    def test_help_and_incomplete_cli_never_stage_or_execute(self):
        with mock.patch.object(runner, "run") as run, mock.patch.object(runner, "child") as child:
            with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as outcome:
                runner.main(["--help"])
            self.assertEqual(outcome.exception.code, 0)
            for args in ([], ["--case", "normal"], ["--worker", "/missing"]):
                with self.assertRaises(ValueError):
                    runner.main(args)
            run.assert_not_called()
            child.assert_not_called()

    def test_exact_own_build_paths_only(self):
        build = (runner.pam.REPO / "target/debug").resolve()
        paths = [build / "wobbegong-gtk-authentication-prompt-fixture",
                 build / "wobbegong-native-authentication-worker", build / "wobbegong-client-exec-evidence"]
        runner.validate_inputs(*paths)
        for index in range(3):
            wrong = paths.copy()
            wrong[index] = Path("/tmp/unadmitted")
            with self.assertRaises(ValueError):
                runner.validate_inputs(*wrong)
        runner.validate_inputs(*paths, build / "wobbegong-authentication-prompt")
        with self.assertRaises(ValueError):
            runner.validate_inputs(*paths, Path("/tmp/unadmitted-prompt"))

    def test_inherited_and_direct_completion_records_cannot_substitute(self):
        error, _, _ = self._run_mocked(runner.ENTRY_COMPLETE, case="entry-normal")
        self.assertIsNone(error)
        for case, output in (("normal", runner.ENTRY_COMPLETE), ("entry-normal", runner.COMPLETE),
                             ("entry-normal", runner.COMPLETE + runner.ENTRY_COMPLETE),
                             ("normal", runner.ENTRY_COMPLETE + runner.COMPLETE),
                             ("entry-normal", runner.ENTRY_COMPLETE * 2)):
            with self.subTest(case=case, output=output):
                error, _, shown = self._run_mocked(output, case=case)
                self.assertIsInstance(error, ValueError)
                self.assertEqual(shown, "")

    def test_actual_prompt_cases_require_explicit_exact_artifact_before_staging(self):
        build = (runner.pam.REPO / "target/debug").resolve()
        with mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            for case in ("entry-real-cancel", "entry-real-deadline"):
                with self.assertRaises(ValueError):
                    runner.run(build / "wobbegong-gtk-authentication-prompt-fixture",
                               build / "wobbegong-native-authentication-worker",
                               build / "wobbegong-client-exec-evidence", Path("/owned-prefix"), case)
            stage.assert_not_called()

    def test_private_namespace_required_before_mutation(self):
        with mock.patch.object(runner.os, "getpid", return_value=2), \
             mock.patch.object(runner.os, "chown") as chown, mock.patch.object(runner.os, "execve") as execute:
            with self.assertRaises(ValueError):
                runner.child(Path("/tmp/unowned"), 1000, 1000, "normal", ["a"] * 4)
            chown.assert_not_called()
            execute.assert_not_called()

    def test_gui_library_limit_is_bounded_and_grammar_stays_exact(self):
        def line(index):
            return f"lib{index}.so => /usr/lib/lib{index}.so (0xabc)\n".encode()
        self.assertEqual(len(runner.libraries(b"".join(line(i) for i in range(160)))), 160)
        for value in (b"", line(1) * 2, b"".join(line(i) for i in range(161)), b"libx => not found\n",
                      b"libx => /tmp/untrusted.so (0xabc)\n", b"\xff"):
            with self.assertRaises(ValueError):
                runner.libraries(value)

    @staticmethod
    def _native_output(counter=False):
        name = runner.COUNTER_TEST if counter else runner.NATIVE_TEST
        complete = runner.COUNTER_COMPLETE if counter else runner.NATIVE_COMPLETE
        return (b"\nrunning 1 test\ntest " + name.encode() + b" ... "
                + complete + b"ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; "
                b"0 measured; 700 filtered out; finished in 3.00s\n\n")

    def test_native_requires_exact_one_test_completion_and_owned_cleanup(self):
        for case in runner.NATIVE_CASES:
            with self.subTest(case=case):
                error, calls, shown = self._run_mocked(self._native_output(), case=case)
                self.assertIsNone(error)
                self.assertEqual(calls[0].args[1], 25)
                self.assertIn(case, calls[0].args[0])
                self.assertIn("exact child cleanup passed", shown)

    def test_native_completion_refuses_skips_substitution_duplicate_and_trailing_output(self):
        good = self._native_output()
        bad = (runner.NATIVE_COMPLETE, good + b"extra", good * 2,
               good.replace(b"0 ignored", b"1 ignored"), good.replace(b"1 passed", b"0 passed"),
               good.replace(b"0 failed", b"1 failed"), good.replace(b"running 1 test", b"running 0 tests"),
               good.replace(runner.NATIVE_TEST.encode(), b"wrong_test"),
               good.replace(runner.NATIVE_COMPLETE, runner.COMPLETE),
               good.replace(runner.NATIVE_COMPLETE, runner.ENTRY_COMPLETE),
               runner.COMPLETE + good, runner.ENTRY_COMPLETE + good, b"CRITICAL\n" + good)
        for output in bad:
            with self.subTest(output=output):
                with self.assertRaises(ValueError):
                    runner.validate_output(output, "native-normal")
        for case in ("normal", "entry-normal"):
            with self.assertRaises(ValueError):
                runner.validate_output(good, case)

    def test_native_artifacts_are_paired_and_exact_before_any_staging(self):
        build = (runner.pam.REPO / "target/debug").resolve()
        inputs = (build / "wobbegong-gtk-authentication-prompt-fixture",
                  build / "wobbegong-native-authentication-worker", build / "wobbegong-client-exec-evidence")
        native = build / "deps/wobbegong_secure_endpoint-0123456789abcdef"
        peer = build / "wobbegong-client-unlock-context-peer-fixture"
        runner.validate_inputs(*inputs, native=native, peer=peer)
        for n, p in ((native, None), (None, peer), (Path("/tmp/unadmitted"), peer),
                     (native, build / "wobbegong-client-profile-peer-fixture"),
                     (native.with_name("wobbegong_secure_endpoint-wrong"), peer)):
            with self.assertRaises(ValueError):
                runner.validate_inputs(*inputs, native=n, peer=p)
        with mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            for case, n, p, prompt in (("native-normal", None, None, None),
                                       ("normal", native, peer, None),
                                       ("native-normal", native, peer, build / "wobbegong-authentication-prompt")):
                with self.assertRaises(ValueError):
                    runner.run(*inputs, Path("/owned-prefix"), case, prompt, n, p)
            stage.assert_not_called()

    def test_native_failure_or_cleanup_failure_never_prints_success(self):
        for kwargs in ({"capture_error": subprocess.TimeoutExpired("synthetic", 25)},
                       {"observation": object()}, {"stop_error": runner.window.FixtureError("synthetic")}):
            error, _, shown = self._run_mocked(self._native_output(), case="native-normal", **kwargs)
            self.assertIsNotNone(error)
            self.assertEqual(shown, "")

    def test_phase_and_timing_diagnostics_never_replace_or_augment_completion(self):
        diagnostic = (b"gtk-unlock-await-ack\n"
                      b"unlock-timing-ms [0, 123, 4999, 10001]\n")
        good = self._native_output(counter=True)
        for case in ("counter-native-unlock-gtk-manual-lock",
                     "counter-native-unlock-gtk-manual-lock-display",
                     "counter-native-unlock-gtk-manual-lock-display-stepped"):
            for output in (diagnostic, diagnostic + good, good + diagnostic):
                with self.subTest(case=case, output=output):
                    error, _, shown = self._run_mocked(output, case=case)
                    self.assertIsInstance(error, ValueError)
                    self.assertEqual(shown, "")

    def test_gtk_composition_requires_its_exact_peer_before_staging(self):
        build = (runner.pam.REPO / "target/debug").resolve()
        inputs = (build / "wobbegong-gtk-authentication-prompt-fixture",
                  build / "wobbegong-native-authentication-worker", build / "wobbegong-client-exec-evidence")
        native = build / "deps/wobbegong_secure_endpoint-0123456789abcdef"
        gtk = build / "wobbegong-gtk-profile-peer-fixture"
        protocol = build / "wobbegong-client-unlock-context-peer-fixture"
        runner.validate_inputs(*inputs, native=native, peer=gtk)
        with mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            for case in runner.NATIVE_CASES + runner.COUNTER_CASES:
                wrong = protocol if case.removeprefix("counter-") in runner.GTK_COMPOSITION_CASES else gtk
                with self.subTest(case=case), self.assertRaises(ValueError):
                    runner.run(*inputs, Path("/owned-prefix"), case, native=native, peer=wrong)
            stage.assert_not_called()

    def test_gtk_cases_keep_every_owned_cleanup_and_refuse_unclassified_failure(self):
        self.assertEqual(runner.GTK_COMPOSITION_CASES, (
            "native-unlock-gtk", "native-unlock-gtk-lock",
            "native-unlock-gtk-display-close", "native-unlock-gtk-reentrant-display",
            "native-unlock-gtk-manual-lock", "native-unlock-gtk-manual-lock-display",
            "native-unlock-gtk-manual-lock-display-stepped",
            "native-unlock-gtk-reunlock", "native-unlock-gtk-reunlock-cooldown",
            "native-unlock-gtk-display-close-stepped", "native-unlock-gtk-reentrant-display-stepped",
            "native-unlock-gtk-content", "native-unlock-gtk-content-lock",
            "native-unlock-gtk-content-source", "native-unlock-gtk-content-display",
            "native-unlock-gtk-content-display-stepped", "native-unlock-gtk-content-catalogue",
            "native-unlock-gtk-content-messages", "native-unlock-gtk-content-expiry",
            "native-unlock-gtk-content-manual-lock", "native-unlock-gtk-content-literal",
        "native-unlock-gtk-content-expiry-paint", "native-unlock-gtk-abandonment",
        "native-unlock-gtk-recovered-abandonment-before-write-reopen",
        "native-unlock-gtk-recovered-abandonment-after-write-reopen",
        "native-unlock-gtk-contact", "native-unlock-gtk-contact-cancel",
        "native-unlock-gtk-contact-expiry", "native-unlock-gtk-contact-source",
        "native-unlock-gtk-contact-display-stepped", "native-unlock-gtk-contact-send"))
        for case in runner.GTK_COMPOSITION_CASES:
            for kwargs in ({"capture_error": subprocess.TimeoutExpired("synthetic", 25)},
                           {"ready_error": runner.window.FixtureError()},
                           {"stop_error": runner.window.FixtureError()}, {"observation": object()}):
                with self.subTest(case=case, fault=tuple(kwargs)):
                    error, _, shown = self._run_mocked(self._native_output(counter=True),
                                                     case="counter-" + case, **kwargs)
                    self.assertIsNotNone(error)
                    self.assertEqual(shown, "")

    def test_counter_mode_requires_distinct_actual_test_and_all_declared_cases(self):
        self.assertEqual(runner.COUNTER_CASES, tuple("counter-" + case for case in runner.NATIVE_CASES)
                         + ("counter-native-cooldown", "counter-native-expiry")
                         + tuple("counter-" + case for case in runner.COMPOSITION_CASES))
        for case in runner.COUNTER_CASES:
            with self.subTest(case=case):
                error, calls, shown = self._run_mocked(self._native_output(counter=True), case=case)
                self.assertIsNone(error)
                self.assertIn(case, calls[0].args[0])
                expected = (265 if case.removeprefix("counter-") in runner.RECOVERED_REOPEN_COMPOSITION_CASES else
                            195 if case.removeprefix("counter-") in runner.RECOVERED_ABANDONMENT_COMPOSITION_CASES else
                            105 if case.removeprefix("counter-") in runner.ABANDONMENT_COMPOSITION_CASES + runner.GTK_ABANDONMENT_COMPOSITION_CASES + runner.GTK_CONTACT_COMPOSITION_CASES else
                            65 if case == "counter-native-unlock-gtk-reunlock" else
                            45 if case.removeprefix("counter-") in runner.CONTENT_COMPOSITION_CASES + runner.GTK_CONTENT_COMPOSITION_CASES else 25)
                self.assertEqual(calls[0].args[1], expected)
                self.assertIn("exact child cleanup passed", shown)

    def test_content_cases_keep_exact_protocol_peer_custody_and_completion(self):
        self.assertEqual(runner.CONTENT_COMPOSITION_CASES, (
            "native-unlock-content", "native-unlock-content-catalogue",
            "native-unlock-content-lock", "native-unlock-content-source", "native-unlock-content-journal")
            + runner.INVITATION_COMPOSITION_CASES)
        for native in runner.CONTENT_COMPOSITION_CASES:
            case = "counter-" + native
            error, calls, shown = self._run_mocked(self._native_output(counter=True), case=case)
            self.assertIsNone(error)
            self.assertEqual(calls[0].args[1], 45)
            self.assertIn(case, shown)
            for output in (b"content-complete\n", self._native_output(counter=True) + b"content-held\n"):
                error, _, shown = self._run_mocked(output, case=case)
                self.assertIsInstance(error, ValueError)
                self.assertEqual(shown, "")

    def test_invitation_cases_require_armed_native_completion_and_the_protocol_peer(self):
        self.assertEqual(runner.INVITATION_COMPOSITION_CASES, (
            "native-unlock-content-invitation-offer", "native-unlock-content-invitation-response",
            "native-unlock-content-invitation-cancel", "native-unlock-content-invitation-source"))
        for native in runner.INVITATION_COMPOSITION_CASES:
            with self.subTest(case=native):
                self.assertIn(native, runner.CONTENT_COMPOSITION_CASES)
                self.assertNotIn(native, runner.GTK_COMPOSITION_CASES)
                case = "counter-" + native
                self.assertIn(case, runner.COUNTER_CASES)
                for output in (runner.COUNTER_COMPLETE, b"invitation-retired\n",
                               self._native_output(counter=True).replace(b"0 ignored", b"1 ignored")):
                    with self.assertRaises(ValueError):
                        runner.validate_output(output, case)

    @unittest.skipUnless(runner.sys.platform == "linux", "Linux namespace fixture file modes")
    def test_invitation_assertion_root_is_private_exclusive_and_never_follows_links(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with mock.patch.object(runner.os, "fchown") as chown:
                runner.stage_invitation_root(root, 1000, 1000)
            target = root / "native-invitation-root"
            self.assertEqual(chown.call_args.args[1:], (1000, 1000))
            self.assertEqual(target.read_bytes(), b"")
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            target.write_bytes(b"existing assertion")
            with self.assertRaises(FileExistsError):
                runner.stage_invitation_root(root, 1000, 1000)
            self.assertEqual(target.read_bytes(), b"existing assertion")
            target.unlink()
            other = root / "other"
            other.write_bytes(b"untouched")
            target.symlink_to(other)
            with self.assertRaises(FileExistsError):
                runner.stage_invitation_root(root, 1000, 1000)
            self.assertEqual(other.read_bytes(), b"untouched")

    def test_gtk_content_requires_native_completion_not_widget_markers(self):
        self.assertEqual(runner.GTK_CONTENT_COMPOSITION_CASES, (
            "native-unlock-gtk-content", "native-unlock-gtk-content-lock",
            "native-unlock-gtk-content-source", "native-unlock-gtk-content-display",
            "native-unlock-gtk-content-display-stepped", "native-unlock-gtk-content-catalogue",
            "native-unlock-gtk-content-messages", "native-unlock-gtk-content-expiry",
            "native-unlock-gtk-content-manual-lock", "native-unlock-gtk-content-literal",
            "native-unlock-gtk-content-expiry-paint"))
        self.assertEqual(len(runner.CASES), len(set(runner.CASES)))
        for native in runner.GTK_CONTENT_COMPOSITION_CASES:
            case = "counter-" + native
            self.assertIn(native, runner.GTK_COMPOSITION_CASES)
            error, calls, shown = self._run_mocked(self._native_output(counter=True), case=case)
            self.assertIsNone(error)
            self.assertEqual(calls[0].args[1], 45)
            self.assertIn(case, shown)
            for marker in (b"content-complete\n", b"content-held\n", b"content-retired\n"):
                for output in (marker, self._native_output(counter=True) + marker):
                    error, _, shown = self._run_mocked(output, case=case)
                    self.assertIsInstance(error, ValueError)
                    self.assertEqual(shown, "")

    def test_joined_custody_failures_attempt_every_owned_cleanup_and_never_accept(self):
        for kwargs in ({"capture_error": subprocess.TimeoutExpired("synthetic", 25)},
                       {"ready_error": runner.window.FixtureError()},
                       {"stop_error": runner.window.FixtureError()}, {"observation": object()}):
            error, _, shown = self._run_mocked(self._native_output(counter=True), case="counter-native-unlock", **kwargs)
            self.assertIsNotNone(error)
            self.assertEqual(shown, "")

    def test_retained_check_cases_require_native_execution_and_exact_completion(self):
        for suffix in ("lock", "account", "storage", "source", "cancel"):
            native = "native-retained-" + suffix
            for case, counter in ((native, False), ("counter-" + native, True)):
                with self.subTest(case=case):
                    self.assertIn(case, runner.CASES)
                    error, calls, shown = self._run_mocked(self._native_output(counter=counter), case=case)
                    self.assertIsNone(error)
                    self.assertIn(case, calls[0].args[0])
                    self.assertEqual(calls[0].args[1], 25)
                    self.assertIn("exact child cleanup passed", shown)
                    for output in (runner.ENTRY_COMPLETE, runner.NATIVE_COMPLETE, runner.COUNTER_COMPLETE):
                        with self.assertRaises(ValueError):
                            runner.validate_output(output, case)

    def test_counter_evidence_cannot_be_replaced_by_legacy_or_skipped_results(self):
        good = self._native_output(counter=True)
        bad = (self._native_output(), runner.COUNTER_COMPLETE, good * 2, good + b"extra",
               good.replace(b"0 ignored", b"1 ignored"), good.replace(b"1 passed", b"0 passed"),
               good.replace(b"0 failed", b"1 failed"), good.replace(b"running 1 test", b"running 0 tests"),
               good.replace(runner.COUNTER_TEST.encode(), runner.NATIVE_TEST.encode()),
               good.replace(runner.COUNTER_COMPLETE, runner.NATIVE_COMPLETE),
               runner.NATIVE_COMPLETE + good, b"CRITICAL\n" + good, b"unclassified\n" + good,
               good.replace(b"3.00s", b"3..00s"))
        for value in bad:
            with self.assertRaises(ValueError):
                runner.validate_output(value, "counter-native-normal")
        for case in runner.DIRECT_CASES + runner.ENTRY_CASES + runner.NATIVE_CASES:
            with self.assertRaises(ValueError):
                runner.validate_output(good, case)

    def test_counter_transcript_allows_only_one_fixed_absent_capacity_diagnostic(self):
        baseline = self._native_output(counter=True)
        marker = b"native-send-preparation-capacity-observation=absent\n"
        good = baseline.replace(runner.COUNTER_COMPLETE, marker + runner.COUNTER_COMPLETE)
        for case in runner.COUNTER_CASES:
            runner.validate_output(baseline, case)
            runner.validate_output(good, case)
        bad = (good.replace(marker, marker * 2), marker + baseline, baseline + marker,
               good.replace(marker, marker.replace(b"absent", b"malformed")),
               good.replace(marker, marker.replace(b"absent", b"inconsistent")),
               good.replace(marker, b"unknown\n"), good + b"extra",
               good.replace(b"0 ignored", b"1 ignored"),
               good.replace(b"0 failed", b"1 failed"),
               good.replace(b"1 passed", b"0 passed"),
               good.replace(runner.COUNTER_COMPLETE, b""),
               good.replace(runner.COUNTER_COMPLETE, runner.COUNTER_COMPLETE * 2))
        for output in bad:
            with self.subTest(output=output), self.assertRaises(ValueError):
                runner.validate_output(output, "counter-native-wrong-password")
        native = self._native_output().replace(runner.NATIVE_COMPLETE,
                                             marker + runner.NATIVE_COMPLETE)
        with self.assertRaises(ValueError):
            runner.validate_output(native, "native-normal")

    def test_counter_cases_require_explicit_native_artifacts_and_exclude_normal_prompt(self):
        build = (runner.pam.REPO / "target/debug").resolve()
        inputs = (build / "wobbegong-gtk-authentication-prompt-fixture",
                  build / "wobbegong-native-authentication-worker", build / "wobbegong-client-exec-evidence")
        native = build / "deps/wobbegong_secure_endpoint-0123456789abcdef"
        peer = build / "wobbegong-client-unlock-context-peer-fixture"
        with mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            for case in runner.COUNTER_CASES:
                for prompt, n, p in ((None, None, None), (None, native, None),
                                     (build / "wobbegong-authentication-prompt", native, peer)):
                    with self.assertRaises(ValueError):
                        runner.run(*inputs, Path("/owned-prefix"), case, prompt, n, p)
            stage.assert_not_called()

    def test_counter_namespace_and_cleanup_failures_never_claim_completion(self):
        for kwargs in ({"capture_error": subprocess.TimeoutExpired("synthetic", 25)},
                       {"observation": object()}, {"stop_error": runner.window.FixtureError("synthetic")}):
            error, _, shown = self._run_mocked(self._native_output(counter=True),
                                              case="counter-native-normal", **kwargs)
            self.assertIsNotNone(error)
            self.assertEqual(shown, "")
        with mock.patch.object(runner.os, "getpid", return_value=2), \
             mock.patch.object(runner.os, "chown") as chown, mock.patch.object(runner.os, "execve") as execute:
            with self.assertRaises(ValueError):
                runner.child(Path("/tmp/unowned"), 1000, 1000, "counter-native-normal", ["a"] * 4)
            chown.assert_not_called()
            execute.assert_not_called()

    def test_counter_storage_requires_exact_empty_owned_persistent_stage(self):
        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(runner.pam, "REPO", Path(temporary)):
            target = Path(temporary) / "target"
            target.mkdir()
            root = target / "wbg-gtk-attempt.public"
            root.mkdir(mode=0o700)
            uid = runner.os.getuid()
            runner.validate_counter_root("counter-native-normal", root, uid)
            runner.validate_counter_root("native-normal", None, uid)
            for case, path, owner in (("counter-native-normal", None, uid), ("native-normal", root, uid),
                                      ("counter-native-normal", root, uid + 1)):
                with self.assertRaises(ValueError):
                    runner.validate_counter_root(case, path, owner)
            root.chmod(0o755)
            with self.assertRaises(ValueError):
                runner.validate_counter_root("counter-native-normal", root, uid)
            root.chmod(0o700)
            (root / "not-fresh").touch()
            with self.assertRaises(ValueError):
                runner.validate_counter_root("counter-native-normal", root, uid)
            alias = target / "wbg-gtk-attempt.link"
            alias.symlink_to(root, target_is_directory=True)
            with self.assertRaises(ValueError):
                runner.validate_counter_root("counter-native-normal", alias, uid)

    def test_gtk_abandonment_requires_both_exact_host_and_gtk_peer_before_staging(self):
        self.assertEqual(runner.GTK_ABANDONMENT_COMPOSITION_CASES,
                         ("native-unlock-gtk-abandonment",
                          "native-unlock-gtk-recovered-abandonment-before-write-reopen",
                          "native-unlock-gtk-recovered-abandonment-after-write-reopen"))
        self.assertEqual(len(set(runner.CASES)), len(runner.CASES))
        build = (runner.pam.REPO / "target/debug").resolve()
        inputs = (build / "wobbegong-gtk-authentication-prompt-fixture",
                  build / "wobbegong-native-authentication-worker", build / "wobbegong-client-exec-evidence")
        native = build / "deps/wobbegong_secure_endpoint-0123456789abcdef"
        peer = build / "wobbegong-gtk-profile-peer-fixture"
        host = build / "wobbegong-authentication-ceremony-host"
        with mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            for wrong_host, wrong_peer in ((None, peer), (inputs[1], peer),
                    (host, build / "wobbegong-client-supervised-abandonment-peer-fixture"),
                    (host, build / "wobbegong-client-unlock-context-peer-fixture")):
                with self.subTest(host=wrong_host, peer=wrong_peer), self.assertRaises(ValueError):
                    runner.run(*inputs, Path("/owned-prefix"), "counter-native-unlock-gtk-abandonment",
                               native=native, peer=wrong_peer, host=wrong_host)
            stage.assert_not_called()

    def test_gtk_abandonment_reuses_supervised_bound_and_requires_exact_completion(self):
        case = "counter-native-unlock-gtk-abandonment"
        good = self._native_output(counter=True)
        error, calls, shown = self._run_mocked(good, case=case)
        self.assertIsNone(error)
        self.assertEqual(calls[0].args[1], 105)
        self.assertIn(case, calls[0].args[0])
        self.assertIn("exact child cleanup passed", shown)
        for output in (b"", runner.COUNTER_COMPLETE, good * 2,
                       good.replace(b"1 passed", b"0 passed"),
                       good.replace(runner.COUNTER_COMPLETE, runner.NATIVE_COMPLETE)):
            with self.subTest(output=output):
                error, _, shown = self._run_mocked(output, case=case)
                self.assertIsInstance(error, ValueError)
                self.assertEqual(shown, "")
        for options in ({"capture_error": subprocess.TimeoutExpired("synthetic", 105)},
                        {"capture_error": ValueError("synthetic")},
                        {"ready_error": runner.window.FixtureError()},
                        {"observation": object()}, {"stop_error": runner.window.FixtureError()}):
            with self.subTest(fault=tuple(options)):
                error, _, shown = self._run_mocked(good, case=case, **options)
                self.assertIsNotNone(error)
                self.assertEqual(shown, "")

    def test_recovered_cases_require_exact_host_peer_and_counter_before_staging(self):
        expected = ("native-unlock-recovered-abandonment",
                    "native-unlock-recovered-abandonment-cooldown",
                    "native-unlock-recovered-abandonment-before-write",
                    "native-unlock-recovered-abandonment-after-write")
        self.assertEqual(runner.RECOVERED_ABANDONMENT_COMPOSITION_CASES, expected)
        self.assertEqual(len(runner.CASES), len(set(runner.CASES)))
        build = (runner.pam.REPO / "target/debug").resolve()
        inputs = (build / "wobbegong-gtk-authentication-prompt-fixture",
                  build / "wobbegong-native-authentication-worker", build / "wobbegong-client-exec-evidence")
        native = build / "deps/wobbegong_secure_endpoint-0123456789abcdef"
        peer = build / "wobbegong-client-supervised-abandonment-peer-fixture"
        host = build / "wobbegong-authentication-ceremony-host"
        with mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            for case in expected:
                self.assertNotIn(case, runner.CASES)
                self.assertIn("counter-" + case, runner.CASES)
                for wrong_host, wrong_peer in ((None, peer), (inputs[1], peer),
                        (host, build / "wobbegong-gtk-profile-peer-fixture"),
                        (host, build / "wobbegong-client-unlock-context-peer-fixture")):
                    with self.subTest(case=case, host=wrong_host, peer=wrong_peer), self.assertRaises(ValueError):
                        runner.run(*inputs, Path("/owned-prefix"), "counter-" + case,
                                   native=native, peer=wrong_peer, host=wrong_host)
            stage.assert_not_called()

    def test_recovered_setup_bound_keeps_exact_completion_and_cleanup_requirements(self):
        good = self._native_output(counter=True)
        for case in runner.RECOVERED_ABANDONMENT_COMPOSITION_CASES:
            case = "counter-" + case
            error, calls, shown = self._run_mocked(good, case=case)
            self.assertIsNone(error)
            self.assertEqual(calls[0].args[1], 195)
            self.assertIn(case, calls[0].args[0])
            self.assertIn("exact child cleanup passed", shown)
            for output in (b"", runner.COUNTER_COMPLETE, good * 2,
                           good.replace(b"1 passed", b"0 passed"),
                           good.replace(runner.COUNTER_COMPLETE, runner.NATIVE_COMPLETE)):
                with self.subTest(case=case, output=output):
                    error, _, shown = self._run_mocked(output, case=case)
                    self.assertIsInstance(error, ValueError)
                    self.assertEqual(shown, "")
            for options in ({"capture_error": subprocess.TimeoutExpired("synthetic", 195)},
                            {"ready_error": runner.window.FixtureError()},
                            {"observation": object()}, {"stop_error": runner.window.FixtureError()}):
                with self.subTest(case=case, fault=tuple(options)):
                    error, _, shown = self._run_mocked(good, case=case, **options)
                    self.assertIsNotNone(error)
                    self.assertEqual(shown, "")

    def test_recovered_reopen_requires_actual_gtk_host_and_counter_before_staging(self):
        expected = ("native-unlock-gtk-recovered-abandonment-before-write-reopen",
                    "native-unlock-gtk-recovered-abandonment-after-write-reopen")
        self.assertEqual(runner.RECOVERED_REOPEN_COMPOSITION_CASES, expected)
        self.assertEqual(len(runner.CASES), len(set(runner.CASES)))
        build = (runner.pam.REPO / "target/debug").resolve()
        inputs = (build / "wobbegong-gtk-authentication-prompt-fixture",
                  build / "wobbegong-native-authentication-worker", build / "wobbegong-client-exec-evidence")
        native = build / "deps/wobbegong_secure_endpoint-0123456789abcdef"
        peer = build / "wobbegong-gtk-profile-peer-fixture"
        host = build / "wobbegong-authentication-ceremony-host"
        with mock.patch.object(runner.os, "getuid", return_value=1000), \
             mock.patch.object(runner.sys, "platform", "linux"), \
             mock.patch.object(runner.tempfile, "mkdtemp") as stage:
            for case in expected:
                self.assertNotIn(case, runner.CASES)
                self.assertIn("counter-" + case, runner.CASES)
                self.assertIn(case, runner.GTK_COMPOSITION_CASES)
                for wrong_host, wrong_peer in ((None, peer), (inputs[1], peer),
                        (host, build / "wobbegong-client-supervised-abandonment-peer-fixture"),
                        (host, build / "wobbegong-client-unlock-context-peer-fixture")):
                    with self.subTest(case=case, host=wrong_host, peer=wrong_peer), self.assertRaises(ValueError):
                        runner.run(*inputs, Path("/owned-prefix"), "counter-" + case,
                                   native=native, peer=wrong_peer, host=wrong_host)
            stage.assert_not_called()

    def test_recovered_reopen_keeps_exact_completion_and_cleanup_requirements(self):
        good = self._native_output(counter=True)
        for case in runner.RECOVERED_REOPEN_COMPOSITION_CASES:
            case = "counter-" + case
            error, calls, shown = self._run_mocked(good, case=case)
            self.assertIsNone(error)
            self.assertEqual(calls[0].args[1], 265)
            self.assertIn(case, calls[0].args[0])
            self.assertIn("exact child cleanup passed", shown)
            for output in (b"", runner.COUNTER_COMPLETE, good * 2,
                           good.replace(b"1 passed", b"0 passed"),
                           good.replace(runner.COUNTER_COMPLETE, runner.NATIVE_COMPLETE)):
                with self.subTest(case=case, output=output):
                    error, _, shown = self._run_mocked(output, case=case)
                    self.assertIsInstance(error, ValueError)
                    self.assertEqual(shown, "")
            for options in ({"capture_error": subprocess.TimeoutExpired("synthetic", 265)},
                            {"ready_error": runner.window.FixtureError()},
                            {"observation": object()}, {"stop_error": runner.window.FixtureError()}):
                with self.subTest(case=case, fault=tuple(options)):
                    error, _, shown = self._run_mocked(good, case=case, **options)
                    self.assertIsNotNone(error)
                    self.assertEqual(shown, "")

    def test_counter_root_is_not_a_user_supplied_normal_cli_state_path(self):
        with mock.patch.object(runner, "run") as run, mock.patch.object(runner, "child") as child:
            with self.assertRaises(ValueError):
                runner.main(["--counter-root", "/unadmitted", "--case", "counter-native-normal"])
            run.assert_not_called()
            child.assert_not_called()


if __name__ == "__main__":
    unittest.main()
