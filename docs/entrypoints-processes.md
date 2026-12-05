# Framework entry points and process execution

These Phase 2 models analyze source without importing frameworks, invoking
subprocesses, or executing the target. Current rule version: `0.3.0`. This rule
change updates fingerprints, including those of existing findings.

## FastAPI request parameters

Resolved instances of `fastapi.FastAPI` and `fastapi.APIRouter` identify route
decorators: `get`, `post`, `put`, `patch`, `delete`, `options`, `head`, and
`api_route`. Module/from imports and assignment aliases are supported.

```python
from typing import Annotated
from fastapi import FastAPI, Body
import subprocess

app = FastAPI()

@app.post("/execute")
def execute(code: Annotated[str, Body()]):
    subprocess.run(["python", "-c", code])
```

The parameter above has `network_request` provenance and reaches the
`subprocess.interpreter` sink. Plain scalar and unannotated route parameters,
optional scalar `T | None` annotations, and direct subclasses of imported
`pydantic.BaseModel` are modeled. Explicit `Query`, `Path`, `Body`, `Header`,
`Cookie`, `Form`, and `File` markers work as defaults or `Annotated` metadata.
Simple string annotations are parsed as AST data, never evaluated.

`Depends` and `Security` results retain caller-only provenance. Unrecognized
annotation types, injected objects, and call-produced defaults without a known
input marker are also caller-only. Request validation is not a code sanitizer.
Custom route factories, decorators, annotation aliases, parameter dependencies,
WebSockets, and cross-file router registration are outside this model.

## Typed request objects

Parameters annotated with imported `fastapi.Request`,
`starlette.requests.Request`, or `django.http.HttpRequest` identify selected
request APIs, even without a locally visible route decorator:

| Request | Modeled data |
|---|---|
| FastAPI / Starlette | `query_params`, `path_params`, `headers`, `cookies`; `body()`, `json()`, `form()`, including awaited calls |
| Django | `GET`, `POST`, `body`, `headers`, `COOKIES`; `read()`, `readline()` |

Collection indexing, `get`, and `getlist` preserve request provenance and
assignment evidence. Untyped variables named `request` are ordinary caller
parameters. Session, state, authenticated user objects, Django `META`, class-based
views, and untyped Django URL registrations are not modeled network sources.

`network_source_modeled` records a supported input model. Authentication,
middleware effects, actual route registration, and deployment exposure remain
unknown and appear as assumptions. These findings do not establish remote code
execution.

## Process execution without a shell

Two independently selectable rules supplement `subprocess.shell`:

| Rule | Argument selected |
|---|---|
| `subprocess.executable` | The first argv element, a dynamic opaque argv value, or explicit `executable=` (including positional `Popen` executable) |
| `subprocess.interpreter` | Code, module, or script selected by a recognized explicit interpreter |

Both apply to `run`, `call`, `check_call`, `check_output`, and `Popen` when
`shell` is false or omitted. With true or unresolved shell settings, the existing
shell rule applies. Expanded keyword arguments keep shell behavior uncertain.

List/tuple literals, assignment aliases, constant indexing, and compatible
branch joins retain individual argv elements. `executable=` overrides the
selected program; `executable=None` uses argv. Imported `sys.executable` is
recognized as Python.

Recognized interpreters include versioned Python/pythonw executables, POSIX
`sh`/`bash`/`dash`/`zsh`/`ksh`, `cmd.exe`, and PowerShell/pwsh. Models cover Python
`-c`/`-m` and script paths, shell `-c`/`-lc` and script paths, cmd `/c`/`/k`, and
PowerShell `-Command`/`-EncodedCommand`/`-File` forms. Common startup flags and
Python `-W`/`-X` options are supported.

Ordinary arguments to fixed programs are negative controls: `['echo', value]`,
`['python', 'trusted.py', value]`, and `['python', '-c', 'print(1)', value]` do not
produce these findings. Literal interpreter payloads are also negative controls;
the scanner does not audit the behavior of literal scripts.

Unknown flags produce `unsupported_process_execution` diagnostics and explicitly
conditional interpreter findings where a dynamic argument may select code or a
script. String/opaque argv platform parsing, PATH/cwd/environment hijacking,
stdin scripts, shell dialect grammar, batch-file dispatch, alternate interpreter
names, and arbitrary program option injection remain outside the model.
Container mutations and calls that may mutate an argv container invalidate its
precise slots and retain unresolved evidence. Unknown function returns remain
`sink_only`; cross-function provenance is not inferred.

JSON, Markdown, optional AI evidence, CLI failure policies, and incomplete-scan
precedence use the existing finding contracts for both rules.

Reference semantics: [FastAPI parameters and bodies](https://fastapi.tiangolo.com/tutorial/body/),
[Django request APIs](https://docs.djangoproject.com/en/5.2/ref/request-response/),
and [Python subprocess arguments](https://docs.python.org/3/library/subprocess.html).
