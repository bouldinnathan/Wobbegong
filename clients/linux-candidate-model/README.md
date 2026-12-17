# Shared synthetic Linux candidate model

This library adapts the existing synthetic `wobbegong-client-core-api` to owned
views and fixed commands. It contains no GTK or other UI framework dependency.
The GTK and Slint Rust candidates use the model. Each candidate still needs its
own native integration, lifecycle, accessibility and packaging evidence.

`model::Model` validates commands through the core. Frameworks render `View`,
submit `Action` or bounded `ExternalInput`, and clear their displayed content
when the model locks, changes context or closes. View booleans describe control
sensitivity; they do not grant authority. Native picker and diagnostics contexts
have private fields and must be freshly obtained from the model.

`file_picker_owner::Owner` correlates one operation with its original context,
deadline and cancellation state. A refusal does not release its slot: the native
adapter must cancel and observe terminal cleanup before acknowledging `terminal`.
It grants no file access and does not run native requests itself.

`persistence::Worker` wraps the core-owned synthetic store without GUI types or
schema parsing. It keeps one write in flight and one latest pending snapshot,
reports fixed failure/durability categories, and restores profiles locked.
Adapters must request `finish` and poll until `terminal` before normal shutdown;
dropping the worker alone does not prove cleanup. GTK and Slint use this shared worker. Slint has local lifecycle and isolated
native locked-restart/corruption evidence; production encrypted storage remains
a separate requirement.

Composer input remains fixed synthetic templates under the frozen comparison
contract. No real conversation content, network peers or credentials are accepted.
This is neither the production secure API nor a stable cross-language ABI.

Run the framework-independent tests with:

```sh
cargo test --locked -p wobbegong-linux-candidate-model
```

The model and owner tests were moved from the GTK candidate without changing
their bodies. A separate integration test exercises the public consumer surface.
