"""Exercise the Supervisor launcher against a temporary profile and stub tools."""
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux router")
class RouterStartupTests(unittest.TestCase):
    def test_interrupted_first_start_retries_only_before_identity(self):
        launcher = Path(__file__).resolve().parents[1] / "packaging/home-assistant/router/run.py"
        main = runpy.run_path(str(launcher))["main"]
        with tempfile.TemporaryDirectory() as temporary:
            home = Path(temporary) / "wobbegong"
            state = home / "wobbegong-router"
            options = dict(private_network=False, mailbox_background="off",
                           **{k: low for k, (low, _) in main.__globals__["LIMITS"].items()})
            tools = Mock()
            main.__globals__.update(HOME=home, STATE=state, CONFIG=home / "config",
                                    USER=os.getuid(), os=Mock(path=os.path), options=lambda: options,
                                    subprocess=tools, signal=Mock(), container_address=lambda: "10.1.1.1")
            tools.run.return_value.returncode = 1
            with self.assertRaisesRegex(SystemExit, "Cannot apply router options"):
                main()
            options["private_network"] = True
            with self.assertRaisesRegex(SystemExit, "First setup was interrupted"):
                main()
            options["private_network"] = False
            tools.run.return_value.returncode = 0
            tools.run.return_value.stdout = b"Router SHA256:" + b"a" * 43
            child = tools.Popen.return_value
            child.poll.side_effect = [None, 0]
            child.wait.return_value = 0
            def launch(*args, **kwargs):
                (state / "daemon-ipc.json").touch()
                return child

            tools.Popen.side_effect = launch
            self.assertEqual(main(), 0)
            self.assertFalse((home / ".first-start").exists())
            key = state / "hop.key"
            key.write_bytes(b"existing identity")
            for interrupted in (False, True):
                if interrupted:
                    (home / ".first-start").touch()
                with self.assertRaisesRegex(SystemExit, "storage is incomplete|First setup was interrupted"):
                    main()
                self.assertEqual(key.read_bytes(), b"existing identity")
            tools.Popen.assert_called_once()


if __name__ == "__main__":
    unittest.main()
