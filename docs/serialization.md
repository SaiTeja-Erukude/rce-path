# Deserialization and checkpoint models

These static rules inspect source and dependency declarations. They never import
the target, install its dependencies, unpickle data, or open a checkpoint.
All three rule IDs are enabled by default and can be selected in `[scan].rules`.

| Rule | Modeled calls and conditions |
|---|---|
| `pickle.load` | `pickle.load`, `pickle.loads`, and `_pickle` equivalents, including aliases and keyword arguments. Unpickling requires trusted serialized content. |
| `yaml.load` | `load`, `load_all`, `unsafe_load(_all)`, and `full_load(_all)`. Inspect positional/keyword `Loader` arguments and their resolved aliases. `Loader`, `CLoader`, `UnsafeLoader`, and `CUnsafeLoader` permit object construction. |
| `torch.load` | Inspect `weights_only`, keyword/positional `pickle_module`, and declared versions. Explicit `False` or an explicit pickle module with the default weights setting permits unrestricted/custom unpickling. |

Builtin YAML `SafeLoader`, `CSafeLoader`, `BaseLoader`, and `CBaseLoader` do not
produce a finding for the modeled Python object-construction chain. FullLoader
and CFullLoader depend on the PyYAML 5.4 fix. Unknown or crossing version ranges
remain uncertain. Without an explicit Loader, the default depends on version;
PyYAML 6 requires a callable Loader, so a missing Loader is an invalid call.

For torch, the modeled default switches at 2.6 when no custom pickle module is
supplied. `weights_only=True` on declared pre-2.6 versions still produces a
finding for the published restricted-unpickler bypass. With unknown versions,
the scanner records uncertainty rather than assuming either default. Restricted
loading in declared patched versions does not produce a finding for this chain;
coverage diagnostics retain the declaration and unverified-runtime assumption.
Custom pickle implementations, dynamic settings, and expanded arguments are
reported conservatively. Invalid or unsupported combinations need human review.

## Dependency evidence

The scanner reads only root `pyproject.toml` (`project.dependencies` and optional
dependency groups) and root `requirements.txt`, each bounded to 64 KB and the
configured file-size limit. It hashes read manifests and attaches relevant
specifier/origin evidence to findings, Markdown reports, and optional AI inputs.
It uses PEP 440 constraints conservatively; exact pins and provable bounds can
establish a side of a version boundary. Conditional/optional dependencies, direct
URLs, prerelease pins, conflicts, and ranges crossing a boundary remain uncertain.
An installed runtime is never inferred from the scanner's own environment.

Requirement includes/options are not followed. Dynamic dependency declarations
and unsupported requirement lines produce coverage diagnostics and keep version
decisions uncertain. Unreadable, oversized, or malformed manifests make the scan
incomplete. Setup scripts and lockfiles are not evaluated; absent supported
evidence means an unknown version.

## Evidence limits

Dataflow remains intraprocedural. A parameter reaching a deserializer is a static
path, with authentication, deployment, serialized-content control, and feasibility
left as assumptions. Controlling a filename is insufficient to establish control
of its contents. Literal filenames and literal serialized inputs can produce
`sink_only` findings: this scanner does not execute or validate their contents.
Unknown transforms retain unresolved-call evidence.

Custom YAML constructors/loaders, monkeypatching, custom safe globals, torch
environment overrides, and TorchScript dispatch are outside these models.
No finding for a modeled chain is not a guarantee of safety for an artifact.

The implementation follows the [Python pickle warning](https://docs.python.org/3/library/pickle.html),
[PyYAML API](https://pyyaml.org/wiki/PyYAMLDocumentation) and
[version 6 source](https://github.com/yaml/pyyaml/blob/6.0/lib/yaml/__init__.py),
the [PyYAML FullLoader fix](https://github.com/yaml/pyyaml/pull/472),
[torch serialization semantics](https://docs.pytorch.org/docs/2.6/notes/serialization.html),
and [torch's restricted-unpickler advisory](https://github.com/pytorch/pytorch/security/advisories/GHSA-53q9-r3pm-6pq6).
