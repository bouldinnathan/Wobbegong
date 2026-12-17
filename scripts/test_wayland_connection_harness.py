from __future__ import annotations

import io
import json
import os
from pathlib import Path
import signal
import subprocess
import tomllib
import types
import unittest
from unittest import mock

from scripts import run_wayland_connection_tests as harness


SOURCE = "registry+https://github.com/rust-lang/crates.io-index"


def metadata() -> bytes:
    packages = []
    nodes = []
    for index, (name, version) in enumerate(harness.WAYLAND.items(), 1):
        identity = f"package-{index}"
        packages.append(
            {"id": identity, "name": name, "version": version, "source": SOURCE}
        )
        nodes.append({"id": identity, "features": []})
    return json.dumps({"packages": packages, "resolve": {"nodes": nodes}}).encode()


class Stream:
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks

    def recv(self, count: int) -> bytes:
        chunk = self.chunks.pop(0)
        assert len(chunk) <= count
        return chunk


class WaylandConnectionHarnessTests(unittest.TestCase):
    def test_experiment_is_standalone_nondefault_and_unpublished(self) -> None:
        manifest = tomllib.loads(harness.MANIFEST.read_text())
        root = tomllib.loads((harness.ROOT / "Cargo.toml").read_text())
        self.assertIn("workspace", manifest)
        self.assertEqual(manifest["features"], {"default": [], "connection-experiment": []})
        self.assertIs(manifest["package"]["publish"], False)
        self.assertIs(manifest["package"]["autobins"], False)
        self.assertIs(manifest["package"]["build"], False)
        self.assertEqual(manifest["bin"][0]["required-features"], ["connection-experiment"])
        self.assertNotIn("testing/wayland_connection", root["workspace"]["members"])
        self.assertEqual(set(manifest["dependencies"]), {"rustix", "wayland-client"})
        self.assertFalse(any(name.startswith("wobbegong-") for name in manifest["dependencies"]))

    def test_fixed_cases_and_wayland_versions(self) -> None:
        self.assertEqual(
            harness.CASES,
            (
                "socketpair",
                "fragmented",
                "malformed",
                "closed",
                "silent",
                "event-burst",
                "cancel",
                "wrong-type",
                "unconnected",
                "environment",
                "adopted",
            ),
        )
        self.assertEqual(
            harness.WAYLAND,
            {
                "wayland-client": "0.31.14",
                "wayland-backend": "0.3.15",
                "wayland-scanner": "0.31.10",
                "wayland-sys": "0.31.11",
            },
        )

    def test_metadata_requires_exact_four_registry_packages_and_no_features(self) -> None:
        harness._metadata(metadata())
        baseline = json.loads(metadata())
        mutations = []

        missing = json.loads(metadata())
        missing["resolve"]["nodes"].pop()
        mutations.append(missing)

        duplicate = json.loads(metadata())
        duplicate["resolve"]["nodes"].append(duplicate["resolve"]["nodes"][0])
        mutations.append(duplicate)

        unknown = json.loads(metadata())
        unknown["packages"].append(
            {"id": "unknown", "name": "wayland-unknown", "version": "1", "source": SOURCE}
        )
        unknown["resolve"]["nodes"].append({"id": "unknown", "features": []})
        mutations.append(unknown)

        for feature in ["system", "log"]:
            changed = json.loads(metadata())
            changed["resolve"]["nodes"][0]["features"] = [feature]
            mutations.append(changed)

        wrong_source = json.loads(metadata())
        wrong_source["packages"][0]["source"] = None
        mutations.append(wrong_source)

        wrong_version = json.loads(metadata())
        wrong_version["packages"][0]["version"] = "0.0.0"
        mutations.append(wrong_version)

        duplicate_package = json.loads(metadata())
        duplicate_package["packages"].append(duplicate_package["packages"][0])
        mutations.append(duplicate_package)

        for invalid_name in [None, 7, []]:
            wrong_name = json.loads(metadata())
            wrong_name["packages"][0]["name"] = invalid_name
            mutations.append(wrong_name)

        for changed in mutations:
            with self.subTest(changed=changed):
                with self.assertRaises(harness.FixtureError):
                    harness._metadata(json.dumps(changed).encode())
        self.assertEqual(json.loads(metadata()), baseline)

    def test_metadata_rejects_malformed_wrong_shapes_and_oversize(self) -> None:
        for data in [
            b"not-json",
            b"[]",
            b"{}",
            b"[" * 2000 + b"0" + b"]" * 2000,
            json.dumps({"packages": [], "resolve": {"nodes": "bad"}}).encode(),
            b" " * (1024 * 1024 + 1),
        ]:
            with self.subTest(length=len(data)):
                with self.assertRaises(harness.FixtureError):
                    harness._metadata(data)

    def test_build_uses_fixed_locked_offline_manifest_feature_and_target(self) -> None:
        work = Path("/fixed/private-work")
        with mock.patch.object(harness, "_cargo", side_effect=[metadata(), b""]) as cargo:
            harness._build(work)
        self.assertEqual(cargo.call_count, 2)
        metadata_command, metadata_output = cargo.call_args_list[0].args
        self.assertEqual(
            metadata_command,
            [
                "cargo",
                "metadata",
                "--locked",
                "--offline",
                "--manifest-path",
                str(harness.MANIFEST),
                "--features",
                "connection-experiment",
                "--format-version",
                "1",
            ],
        )
        self.assertEqual(metadata_output, work / "metadata.json")
        build_command, build_output = cargo.call_args_list[1].args
        self.assertEqual(
            build_command,
            [
                "cargo",
                "build",
                "--locked",
                "--offline",
                "--manifest-path",
                str(harness.MANIFEST),
                "--features",
                "connection-experiment",
                "--target-dir",
                str(harness.TARGET),
            ],
        )
        self.assertEqual(build_output, work / "build-output")

    def test_spawn_is_no_argument_empty_environment_closed_fd_child(self) -> None:
        stream = object()
        child = object()
        with mock.patch.object(subprocess, "Popen", return_value=child) as popen:
            self.assertIs(harness._spawn(stream), child)
            self.assertIs(harness._spawn(stream, environment=True), child)
        ordinary, negative = popen.call_args_list
        self.assertEqual(ordinary.args, ([str(harness.BINARY)],))
        self.assertEqual(ordinary.kwargs["cwd"], "/")
        self.assertEqual(ordinary.kwargs["env"], {})
        self.assertIs(ordinary.kwargs["stdin"], stream)
        self.assertIs(ordinary.kwargs["stdout"], subprocess.DEVNULL)
        self.assertIs(ordinary.kwargs["stderr"], subprocess.DEVNULL)
        self.assertTrue(ordinary.kwargs["close_fds"])
        self.assertTrue(ordinary.kwargs["start_new_session"])
        self.assertEqual(negative.args, ([str(harness.BINARY)],))
        self.assertEqual(negative.kwargs["env"], {"WAYLAND_DISPLAY": "invalid"})
        for key in ordinary.kwargs:
            if key != "env":
                self.assertIs(negative.kwargs[key], ordinary.kwargs[key])

    def test_request_accepts_only_exact_fragmented_twelve_byte_sync_packet(self) -> None:
        child = object()
        good = b"\x01\x00\x00\x00\x00\x00\x0c\x00\x02\x00\x00\x00"
        with (
            mock.patch.object(harness.select, "select", return_value=([object()], [], [])),
            mock.patch.object(harness.owned, "_observe", return_value=None),
            mock.patch.object(harness.time, "monotonic", return_value=1.0),
        ):
            self.assertEqual(harness._request(Stream([good[:3], good[3:]]), child, 2.0), 2)

        malformed = [
            b"\x02\x00\x00\x00\x00\x00\x0c\x00\x02\x00\x00\x00",
            b"\x01\x00\x00\x00\x00\x00\x08\x00\x02\x00\x00\x00",
            b"\x01\x00\x00\x00\x00\x00\x0c\x00\x03\x00\x00\x00",
        ]
        for packet in malformed:
            with self.subTest(packet=packet):
                with (
                    mock.patch.object(harness.select, "select", return_value=([object()], [], [])),
                    mock.patch.object(harness.owned, "_observe", return_value=None),
                    mock.patch.object(harness.time, "monotonic", return_value=1.0),
                    self.assertRaises(harness.FixtureError),
                ):
                    harness._request(Stream([packet]), child, 2.0)

    def test_request_rejects_early_eof_deadline_and_child_exit(self) -> None:
        child = object()
        cases = [
            ([b""], 1.0, None),
            ([b"ignored"], 2.0, None),
            ([b"ignored"], 1.0, object()),
        ]
        for chunks, now, outcome in cases:
            with self.subTest(now=now, outcome=outcome):
                with (
                    mock.patch.object(harness.select, "select", return_value=([object()], [], [])),
                    mock.patch.object(harness.owned, "_observe", return_value=outcome),
                    mock.patch.object(harness.time, "monotonic", return_value=now),
                    self.assertRaises(harness.FixtureError),
                ):
                    harness._request(Stream(chunks), child, 2.0)

    def test_status_accepts_exact_normal_and_signal_waitid_results(self) -> None:
        exited = types.SimpleNamespace(si_code=os.CLD_EXITED, si_status=71)
        killed = types.SimpleNamespace(si_code=os.CLD_KILLED, si_status=signal.SIGKILL)
        with mock.patch.object(harness, "_await", return_value=exited):
            harness._status(object(), 71, 9.0)
            with self.assertRaises(harness.FixtureError):
                harness._status(object(), 0, 9.0)
        with mock.patch.object(harness, "_await", return_value=killed):
            harness._status(object(), -signal.SIGKILL, 9.0)
            with self.assertRaises(harness.FixtureError):
                harness._status(object(), 0, 9.0)

    def test_run_rejects_invalid_or_missing_prefix_before_build(self) -> None:
        admitted = {
            "sys.platform": "linux",
            "os.getuid": 1000,
            "signal.getsignal": signal.SIG_DFL,
        }
        with (
            mock.patch.object(harness.sys, "platform", admitted["sys.platform"]),
            mock.patch.object(harness.os, "getuid", return_value=admitted["os.getuid"]),
            mock.patch.object(harness.signal, "getsignal", return_value=admitted["signal.getsignal"]),
            mock.patch.object(harness, "_build") as build,
        ):
            for case, prefix in [("unknown", None), ("adopted", None)]:
                with self.subTest(case=case), self.assertRaises(harness.FixtureError):
                    harness.run(case, prefix)
            build.assert_not_called()

    def test_observed_child_resource_limits_must_be_finite_and_lowered(self) -> None:
        child = types.SimpleNamespace(pid=123)
        with mock.patch.object(harness.owned, "_observe", return_value=None):
            with mock.patch.object(harness.resource, "prlimit", side_effect=[
                (0, 0), (256 * 1024 * 1024, 256 * 1024 * 1024), (2, 2), (64, 64)
            ]) as limits:
                harness._limits(child)
                self.assertEqual(limits.call_count, 4)
            for invalid in [(-1, -1), (0, 1), (1, 1)]:
                with mock.patch.object(harness.resource, "prlimit", return_value=invalid):
                    with self.assertRaises(harness.FixtureError):
                        harness._limits(child)

    def test_compositor_cleanup_is_attempted_even_if_peer_cleanup_fails(self) -> None:
        child, compositor = object(), object()
        with mock.patch.object(harness.owned, "_stop", side_effect=[harness.FixtureError(), None]) as stop:
            with self.assertRaises(harness.FixtureError):
                harness._stop_pair(child, compositor)
        self.assertEqual(stop.call_args_list, [mock.call(child), mock.call(compositor)])

    def test_run_returns_only_fixed_nonproduction_results(self) -> None:
        with (
            mock.patch.object(harness.sys, "platform", "linux"),
            mock.patch.object(harness.os, "getuid", return_value=1000),
            mock.patch.object(harness.signal, "getsignal", return_value=signal.SIG_DFL),
            mock.patch.object(harness.tempfile, "mkdtemp", return_value="/tmp/fixed-work"),
            mock.patch.object(harness, "_build") as build,
            mock.patch.object(harness, "_pair") as pair,
            mock.patch.object(harness, "_adopted") as adopted,
        ):
            self.assertEqual(
                harness.run("socketpair", None),
                {
                    "case": "socketpair",
                    "passed": True,
                    "native_connection": False,
                    "window_mapped": False,
                    "production_display_authorized": False,
                },
            )
            prefix = Path("/fixed/weston")
            self.assertEqual(
                harness.run("adopted", prefix),
                {
                    "case": "adopted",
                    "passed": True,
                    "native_connection": True,
                    "window_mapped": False,
                    "production_display_authorized": False,
                },
            )
        self.assertEqual(build.call_count, 2)
        pair.assert_called_once_with("socketpair")
        adopted.assert_called_once_with(prefix, Path("/tmp/fixed-work"))

    def test_main_has_fixed_success_and_failure_json(self) -> None:
        success = {
            "case": "socketpair",
            "passed": True,
            "native_connection": False,
            "window_mapped": False,
            "production_display_authorized": False,
        }
        with (
            mock.patch.object(harness.sys, "argv", ["runner", "--case", "socketpair"]),
            mock.patch.object(harness, "run", return_value=success),
            mock.patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            self.assertEqual(harness.main(), 0)
            self.assertEqual(output.getvalue(), json.dumps(success, sort_keys=True) + "\n")
        with (
            mock.patch.object(harness.sys, "argv", ["runner", "--case", "socketpair"]),
            mock.patch.object(harness, "run", side_effect=harness.FixtureError()),
            mock.patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            self.assertEqual(harness.main(), 1)
            self.assertEqual(
                output.getvalue(),
                json.dumps(
                    {
                        "case": "socketpair",
                        "passed": False,
                        "production_display_authorized": False,
                    },
                    sort_keys=True,
                )
                + "\n",
            )


if __name__ == "__main__":
    unittest.main()
