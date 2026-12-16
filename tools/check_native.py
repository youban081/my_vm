"""Compile trusted syntax probes only; never execute the resulting code."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

PROBES = {
    "c23": ("cc", "-std=c23", ".c", "static_assert(sizeof(int) >= 2);\nint main(void) { int *p = nullptr; return p != nullptr; }\n"),
    "cpp23": ("c++", "-std=c++23", ".cpp", "#include <expected>\nconstexpr int f() { if consteval { return 1; } else { return 2; } }\nstatic_assert(f() == 1);\nint main() { std::expected<int, int> value(1); return value.value(); }\n"),
}


def probe() -> dict:
    results = {}
    with tempfile.TemporaryDirectory(prefix="vm-native-syntax-") as folder:
        for name, (compiler, standard, suffix, source) in PROBES.items():
            executable = shutil.which(compiler)
            if executable is None:
                results[name] = {"status": "missing"}
                continue
            path = Path(folder) / (name + suffix)
            path.write_text(source)
            try:
                result = subprocess.run([executable, standard, "-Wall", "-Wextra", "-Werror",
                                         "-pedantic-errors", "-fsyntax-only", str(path)],
                                        capture_output=True, text=True, timeout=20)
                results[name] = {"status": "passed" if result.returncode == 0 else "failed",
                                 "standard": standard, "diagnostics": result.stderr,
                                 "scope": "selected syntax/library features only; no runtime or full conformance claim"}
            except (OSError, subprocess.TimeoutExpired) as error:
                results[name] = {"status": "error", "reason": type(error).__name__}
    return results


if __name__ == "__main__":
    results = probe()
    print(json.dumps(results, indent=2))
    raise SystemExit(0 if all(r["status"] == "passed" for r in results.values()) else 1)
