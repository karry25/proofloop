# Product mode: real dependencies (CP12)
Real users bring normal apps with normal dependencies. Empty stand-ins are a FALLBACK only and are always listed as "not really tested".
| Step | Status |
|---|---|
| Read requirements*.txt, pyproject.toml, setup.cfg; reject URLs, VCS, local paths, -r/option lines and hash pins (listed, never followed) | built, tested |
| Install WHEELS ONLY (never setup.py) into a fresh dir from a LOCAL wheel directory, offline (`PL_WHEEL_DIR`) | built, drilled (tests/test_plus_deps.py) |
| Mount the installed tree read-only at /deps in the sandbox; sandbox keeps no network | built, drilled |
| Anything not installed falls back to a stand-in and appears in the scorecard "not checked" list | built, drilled |
| Online mode: same pip call through a ProofLoop-run proxy that allows only pypi.org and files.pythonhosted.org, with size and time caps | DESIGN ONLY, not built or tested (needs a host with network; owner decision) |
| Packages that need compiling (sdist only), native libs, GPU, model weights | not supported: stay stand-ins |
Security notes: install runs outside the sandbox but only unpacks wheels (no code from the project runs); the project cannot choose index URLs; dependency code does run later inside the sandbox like any project code.
