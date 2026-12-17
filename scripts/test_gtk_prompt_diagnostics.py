"""Regressions for the actual native assertion/GTK collector framing seam."""
import ast
import contextlib
import io
from pathlib import Path
import re
import unittest

from scripts.gtk_prompt_diagnostics import fixed_contact_prompt_steps


REPO = Path(__file__).resolve().parents[1]
NATIVE_SOURCE = REPO / (
    "crates/secure-endpoint/src/integration_evidence/"
    "native_authentication_attempt_client_tests.rs"
)
STEPS = ("empty", "ready", "worker-checked", "acknowledged", "worker-reaped", "other",
         "entry-refused", "zero-exit", "restarting", "consent-pending", "startup-reaped")


def native_frame(step="ready", *, helper_exit="nonzero", legacy=False, **overrides):
    """Use the producer's format string, not a copy of the parser's grammar."""
    source = NATIVE_SOURCE.read_text()
    formats = re.findall(r'"(native diagnostic source [^"\n]+)"', source)
    assert len(formats) == 1, "native diagnostic frame changed; review the seam"
    assert formats[0].endswith("; no acceptance; helper-exit={}"), (
        "native diagnostic frame changed; review the seam"
    )
    values = {
        "source": "client_contact_fixture_tests.rs", "line": "45",
        "classification": "panic", "cause": "panic", "phase": "joined-prompt-timeout",
        "prompt_step": step, "fixture_mutex:?": "None", "timings:?": "None",
        "contact_timings:?": "None", "abandonment:?": "None",
    }
    values.update(overrides)
    frame = formats[0]
    for name, value in values.items():
        frame = frame.replace("{" + name + "}", value)
    frame = frame.replace("{}", helper_exit)
    assert "{" not in frame and "}" not in frame
    if legacy:
        frame = frame.removesuffix("; helper-exit=" + helper_exit)
    return frame.encode("ascii")


def native_phase_labels():
    source = NATIVE_SOURCE.read_text()
    _, phases = source.split("const DIAGNOSTIC_PHASES: &[&str] = &[", 1)
    phases, _ = phases.split("\n    ];", 1)
    labels = re.findall(r'"([a-z0-9=.-]+)"', phases)
    assert labels and len(labels) == len(set(labels))
    return labels


class GtkPromptDiagnosticsTests(unittest.TestCase):
    def test_actual_producer_enum_phases_preserve_every_prompt_state(self):
        phases = native_phase_labels()
        enums = [phase for phase in phases if "=" in phase]
        self.assertEqual(len(enums), 19, "producer enum phases changed; review the seam")
        for phase in enums + [" | ".join(phases)]:
            for step in STEPS:
                for legacy in (False, True):
                    with self.subTest(phase=phase, step=step, legacy=legacy):
                        self.assertEqual(fixed_contact_prompt_steps(
                            native_frame(step, phase=phase, legacy=legacy)), [step])

    def test_unknown_or_malformed_enum_phase_values_are_refused(self):
        for phase in (
            "private=value", "native-contact-unlock-prompt-stage=private",
            "native-peer-helper-stage=private", "native-peer-helper-stage=",
            "native-peer-helper-stage=connected=private",
            "native-contact-unlock-prompt-stage=Configure-succeeded",
            "native-contact-unlock-prompt-stage=configure-succeeded-extra",
            "native-contact-unlock-prompt-stage=configure-succeeded | private=value",
            "native-contact-unlock-prompt-stage=configure-succeeded; private=value",
        ):
            with self.subTest(phase=phase):
                self.assertEqual(fixed_contact_prompt_steps(native_frame(phase=phase)), [])

    def test_outer_frame_recovers_all_fixed_states_lost_by_old_standalone_filter(self):
        for step in STEPS:
            with self.subTest(step=step):
                output = native_frame(step)
                old_accepted = {b"native-contact-prompt-step=" + s.encode() for s in STEPS}
                self.assertFalse(any(line in old_accepted for line in output.splitlines()))
                self.assertEqual(fixed_contact_prompt_steps(output), [step])

    def test_standalone_markers_remain_supported(self):
        output = b"\n".join(b"native-contact-prompt-step=" + s.encode() for s in STEPS)
        self.assertEqual(fixed_contact_prompt_steps(output), list(STEPS))

    def test_all_fixed_helper_exit_categories_preserve_all_fixed_prompt_states(self):
        for category in ("success", "nonzero", "signal"):
            for step in STEPS:
                with self.subTest(category=category, step=step):
                    self.assertEqual(fixed_contact_prompt_steps(
                        native_frame(step, helper_exit=category)), [step])

    def test_legacy_outer_frames_remain_supported_for_all_fixed_states(self):
        for step in STEPS:
            with self.subTest(step=step):
                self.assertEqual(fixed_contact_prompt_steps(native_frame(step, legacy=True)),
                                 [step])

    def test_unknown_or_malformed_helper_exit_fields_are_refused(self):
        for category in ("", "private-value", "unknown", "0", "Nonzero", "nonzero-extra",
                         " nonzero", "nonzero ", "nonzero; private=value",
                         "nonzero; helper-exit=signal", "nonzero\x00"):
            with self.subTest(category=category):
                self.assertEqual(fixed_contact_prompt_steps(
                    native_frame(helper_exit=category)), [])
        valid = native_frame()
        for bad in (valid.replace(b"helper-exit=", b"unrecognized-exit="),
                    valid.replace(b"; no acceptance; helper-exit=nonzero",
                                  b"; helper-exit=nonzero; no acceptance"),
                    valid + b"; private=value"):
            self.assertEqual(fixed_contact_prompt_steps(bad), [])

    def test_producer_exit_categories_still_match_the_parser_contract(self):
        source = NATIVE_SOURCE.read_text()
        _, exit_mapping = source.split('no acceptance; helper-exit={}', 1)
        exit_mapping, _ = exit_mapping.split("break;", 1)
        self.assertEqual(re.findall(r'"([a-z-]+)"', exit_mapping),
                         ["success", "nonzero", "signal"])

    def test_rust_panic_envelope_and_private_surroundings_are_not_retained(self):
        output = (b"private prefix\nthread 'test' panicked at /private/source.rs:2088:17:\n"
                  + native_frame() + b"\nprivate suffix\n")
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
            self.assertEqual(fixed_contact_prompt_steps(output), ["ready"])
        self.assertEqual(stream.getvalue(), "")

    def test_realistic_debug_values_and_multi_phase_header(self):
        output = native_frame(
            "worker-checked", phase="native-contact-idle-refused | joined-prompt-timeout",
            **{"fixture_mutex:?": 'Some(("contended", "inhibit", "count"))',
               "timings:?": "Some([1, 2, 3, 4])", "contact_timings:?": "Some([5, 6])",
               "abandonment:?": "Some([2, 1, 2, 2, 1, 32100])"},
        )
        self.assertEqual(fixed_contact_prompt_steps(output), ["worker-checked"])
        self.assertEqual(fixed_contact_prompt_steps(native_frame(phase="")), ["ready"])
        self.assertEqual(fixed_contact_prompt_steps(native_frame(source="unknown", line="0")),
                         ["ready"])

    def test_unknown_unavailable_and_partial_values_are_not_observations(self):
        for value in ("unavailable", "unknown", "private-value", "ready-extra", "Ready",
                      " ready", "ready ", "worker-checked-extra", ""):
            for output in (native_frame(value), b"native-contact-prompt-step=" + value.encode()):
                with self.subTest(value=value, outer=output.startswith(b"native diagnostic")):
                    self.assertEqual(fixed_contact_prompt_steps(output), [])

    def test_incomplete_reordered_and_spoofed_frames_are_rejected(self):
        valid = native_frame()
        fields = valid.split(b"; ")
        bad = [b"prefix " + valid, b'"' + valid + b'"', valid + b" suffix", valid[:-1],
               b"; ".join(fields[1:]), b"; ".join(fields[:-2]),
               b"; ".join([fields[0], fields[2], fields[1], *fields[3:]]),
               valid.replace(b"; fixture mutex observation None", b"; fixture mutex observation "),
               valid.replace(b"; unlock timing ms None", b"; wrong field None"),
               valid.replace(b"; native-contact-prompt-step=ready;", b" native-contact-prompt-step=ready;"),
               b"private native-contact-prompt-step=ready; private",
               valid.replace(b"class panic", b"invalid header"),
               valid.replace(b"phase joined-prompt-timeout", b"phase private data")]
        for index, output in enumerate(bad):
            with self.subTest(case=index):
                self.assertEqual(fixed_contact_prompt_steps(output), [])

    def test_duplicate_fields_in_a_row_are_ambiguous(self):
        for second in (b"ready", b"worker-reaped", b"private-value"):
            bad = native_frame().replace(
                b"; fixture mutex observation None",
                b"; fixture mutex observation native-contact-prompt-step=" + second)
            self.assertEqual(fixed_contact_prompt_steps(bad), [])
        self.assertEqual(fixed_contact_prompt_steps(
            b"native-contact-prompt-step=ready native-contact-prompt-step=ready"), [])

    def test_ordered_independent_rows_and_crlf(self):
        output = (native_frame("ready") + b"\r\nprivate\r\n"
                  b"native-contact-prompt-step=worker-checked\r\n"
                  + native_frame("acknowledged") + b"\r\n")
        self.assertEqual(fixed_contact_prompt_steps(output),
                         ["ready", "worker-checked", "acknowledged"])

    def test_binary_and_control_byte_fragments_cannot_become_rows(self):
        for byte in (b"\x00", b"\x0b", b"\x0c", b"\r", b"\x1b", b"\xff"):
            for output in (b"private" + byte + native_frame(),
                           native_frame().replace(b"observation None", b"observation " + byte),
                           b"private" + byte + b"native-contact-prompt-step=ready"):
                self.assertEqual(fixed_contact_prompt_steps(output), [])

    def test_input_row_and_retained_observations_are_bounded(self):
        marker = b"native-contact-prompt-step=ready\n"
        self.assertEqual(fixed_contact_prompt_steps(marker * 64), ["ready"] * 64)
        self.assertEqual(fixed_contact_prompt_steps(marker * 65), [])
        at_limit = b"x" * (4 * 1024 * 1024 - len(marker) - 1) + b"\n" + marker
        self.assertEqual(fixed_contact_prompt_steps(at_limit), ["ready"])
        self.assertEqual(fixed_contact_prompt_steps(at_limit + b"x"), [])
        self.assertEqual(fixed_contact_prompt_steps(native_frame(**{
            "fixture_mutex:?": "x" * (64 * 1024)})), [])

    def test_non_bytes_input_refuses_without_echoing(self):
        for value in (None, "native-contact-prompt-step=ready", bytearray(b"private"), 42):
            self.assertEqual(fixed_contact_prompt_steps(value), [])

    def test_function_embeds_without_module_globals(self):
        source = (REPO / "scripts/gtk_prompt_diagnostics.py").read_text()
        function = next(node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef))
        namespace = {}
        exec(compile(ast.Module(body=[function], type_ignores=[]), "<fixed-parser>", "exec"),
             namespace)
        self.assertEqual(namespace["fixed_contact_prompt_steps"](native_frame()), ["ready"])


if __name__ == "__main__":
    unittest.main()
