"""Select execution-bearing argv slots without treating every argument as code."""

from __future__ import annotations

import re

PROCESS_NAMES = tuple(
    f"subprocess.{name}" for name in ("run", "call", "check_call", "check_output", "Popen")
)


def interpreter_slots(executable: str, argv: tuple[str | None, ...]) -> tuple[int, ...] | None:
    """Return code/script indices, () for a known non-interpreter, None if unresolved."""
    name = executable.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
    python = bool(re.fullmatch(r"python(?:w)?(?:\d+(?:\.\d+)*)?", name))
    shell = name in {"sh", "bash", "dash", "zsh", "ksh"}
    windows_shell = name in {"cmd", "powershell", "pwsh"}
    if not (python or shell or windows_shell):
        return ()
    index = 1
    while index < len(argv):
        arg = argv[index]
        if arg is None:
            return None  # Unknown flags may select a different execution mode.
        lower = arg.lower()
        if python and arg in {"-c", "-m"}:
            return (index + 1,) if index + 1 < len(argv) else ()
        if shell and arg.startswith("-") and "c" in arg[1:] and not arg.startswith("--"):
            return (index + 1,) if index + 1 < len(argv) else ()
        if windows_shell and lower in {"/c", "/k", "-command", "-c", "-encodedcommand", "-enc"}:
            return tuple(range(index + 1, len(argv)))
        if windows_shell and lower in {"-file", "-f"}:
            return (index + 1,) if index + 1 < len(argv) else ()
        if arg == "--":
            return (index + 1,) if index + 1 < len(argv) else ()
        if not arg.startswith("-") and not (name == "cmd" and arg.startswith("/")):
            return (index,)
        if python and arg in {"-W", "-X"}:
            index += 2
        elif python and (
            arg in {"-u", "-B", "-I", "-s", "-S", "-E", "-O", "-OO", "-q", "-b", "-bb"}
            or arg.startswith(("-W", "-X"))
        ):
            index += 1
        elif shell and arg in {"-l", "-e", "-u", "-x", "-s"}:
            index += 1
        elif windows_shell and lower in {
            "/d",
            "/s",
            "/q",
            "-noprofile",
            "-noninteractive",
            "-nologo",
        }:
            index += 1
        else:
            return None
    return ()
