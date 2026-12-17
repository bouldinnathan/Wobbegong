"""Fixed support declarations, not permissions or a runtime readiness probe."""


BACKENDS = ("web", "gtk", "qt")
WEB_ACTIONS = ("command_palette", "command_palette_cancel", "history_start", "history_end")
WEB_VIEWPORTS = ("desktop", "mobile")


def describe_backend(backend: str, *, api_version=1) -> dict:
    # Lazy import keeps the pure declarations usable by the protocol and the
    # dependency-free launcher without importing any optional GUI driver.
    try:
        from .protocol import (MAX_COMMANDS, MAX_CONTROLS, MAX_INPUT, MAX_LABEL,
                               MAX_JSON_DEPTH, MAX_REQUEST, MAX_RESPONSE, validate_api_version)
    except ImportError:
        from protocol import (MAX_COMMANDS, MAX_CONTROLS, MAX_INPUT, MAX_LABEL,
                              MAX_JSON_DEPTH, MAX_REQUEST, MAX_RESPONSE, validate_api_version)

    if type(backend) is not str or backend not in BACKENDS:
        raise ValueError("Unknown GUI test backend")
    validate_api_version(api_version, backend)
    # Fresh containers on each call: callers cannot change later declarations.
    operations = {"capabilities": [], "inspect": [], "close": [],
                  "click": ["button"]}
    if backend == "web":
        operations["click"].append("checkbox")
        operations["set_text"] = ["text"]
        operations["click_prompt"] = ["button"]
        operations["action"] = []
    if backend in {"web", "qt"}:
        operations["choose"] = ["select"]
    unsupported = ["screenshots", "keyboard", "drag_and_drop", "file_chooser",
                   "arbitrary_code", "production_state", "network_api"]
    if backend == "web":
        unsupported.append("arbitrary_browser_prompts")
    result = {
        "protocol": f"GuiTestApiV{api_version}", "v": api_version, "backend": backend,
        "mode": "synthetic", "transport": "inherited-stdio",
        "production_available": False, "operations": operations,
        "actions": list(WEB_ACTIONS) if backend == "web" else [],
        "viewports": list(WEB_VIEWPORTS) if backend == "web" else [],
        "limits": {
            "request_bytes": MAX_REQUEST, "response_bytes": MAX_RESPONSE,
            "commands_per_session": MAX_COMMANDS, "controls": MAX_CONTROLS,
            "input_bytes": MAX_INPUT, "label_bytes": MAX_LABEL,
            "json_depth": MAX_JSON_DEPTH,
        },
        "unsupported": unsupported,
    }
    if api_version == 2:
        result["observations"] = {"attachment": {
            "statuses": ["absent", "queued", "in-progress", "ready", "cancelled", "failed"],
            "progress_basis_points": [2500, 5000, 7500],
            "failure_codes": ["synthetic-transient", "deadline-expired"],
            "metadata_available": False,
        }}
    return result
