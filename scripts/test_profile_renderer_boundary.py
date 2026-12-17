from __future__ import annotations

import unittest

from scripts import validate_profile_renderer_boundary as boundary


class RendererBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lines = {
            name: f"{name} v0.1.0 (/fixed/source)|" + ",".join(sorted(features))
            for name, features in {
                boundary.RENDERER: boundary.RENDERER_FEATURES,
                boundary.SESSION: boundary.SESSION_FEATURES,
                "wobbegong-secure-client-age": {"linux-view-age-evidence"},
                "wobbegong-secure-client-channel": {"tls-pair-evidence"},
                "wobbegong-secure-client-contract": {"response-contract-evidence"},
            }.items()
        }

    def graph(self) -> str:
        return "\n".join(self.lines.values()) + "\n"

    def test_expected_graph_and_cargo_duplicate_markers(self) -> None:
        graph = self.graph() + self.lines[boundary.SESSION] + " (*)\n"
        graph += "gtk4 v0.10.3|v4_14\nlibc v0.2.0|\n"
        self.assertEqual(set(boundary.inspect_graph(graph)), boundary.CLIENT_PACKAGES)

    def test_endpoint_repository_and_new_internal_dependency_are_rejected(self) -> None:
        for name in ("wobbegong-secure-endpoint", "wobbegong-secure-repository",
                     "wobbegong-secure-repository-linux", "wobbegong-new-authority"):
            with self.subTest(name=name), self.assertRaises(boundary.BoundaryError):
                boundary.inspect_graph(self.graph() + f"{name} v0.1.0|\n")

    def test_core_authority_features_are_rejected_including_duplicate_nodes(self) -> None:
        for feature in ("linux-core-session-evidence", "linux-core-profile-evidence",
                        "linux-core-unlock-intent-evidence", "linux-client-attachment-evidence"):
            with self.subTest(feature=feature), self.assertRaises(boundary.BoundaryError):
                boundary.inspect_graph(self.graph() + f"{boundary.SESSION} v0.1.0|{feature} (*)\n")

    def test_prompt_and_fixture_features_are_rejected(self) -> None:
        for feature in ("linux-gtk-authentication-prompt-client", "linux-gtk-contact-prompt-client",
                        "linux-gtk-creation-prompt-client", "linux-gtk-profile-window-tests"):
            with self.subTest(feature=feature), self.assertRaises(boundary.BoundaryError):
                boundary.inspect_graph(self.graph() + f"{boundary.RENDERER} v0.1.0|{feature}\n")

    def test_missing_nodes_and_features_are_rejected(self) -> None:
        original = dict(self.lines)
        for name in original:
            self.lines = {key: value for key, value in original.items() if key != name}
            with self.subTest(name=name), self.assertRaises(boundary.BoundaryError):
                boundary.inspect_graph(self.graph())
        self.lines = original
        with self.assertRaises(boundary.BoundaryError):
            boundary.inspect_graph(self.graph().replace("linux-gui-peer-evidence,", ""))

    def test_malformed_output_is_rejected_without_echo(self) -> None:
        for value in ("", "private output", self.graph() + "bad|private\n"):
            with self.subTest(value=bool(value)), self.assertRaisesRegex(
                boundary.BoundaryError, "^profile-renderer-boundary-invalid$"
            ):
                boundary.inspect_graph(value)


if __name__ == "__main__":
    unittest.main()
