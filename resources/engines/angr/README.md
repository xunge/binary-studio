# Binary Studio angr worker

A fixed, persistent Python program with one isolated static-analysis session.
It never executes target binaries or starts symbolic execution. It does not
install packages, open a service, or load user Python scripts.

Validated environment: Python 3.12.16 arm64, angr/CLE/archinfo/PyVEX 10.0.7,
Capstone 5.0.9. This angr includes `angr.claripy` and `angr.ailment`; standalone
`claripy` and `ailment` are absent. Detection imports and exercises the actual
integrated modules. Optional Unicorn native-library diagnostics go to stderr;
Unicorn is not used by this static pipeline.

Start with the configured Python executable, `-u`, and this `worker.py` path.
stdin/stdout use schemaVersion 1 JSONL. stdout's OS descriptor is isolated from
both Python and native dependency output before dependency imports.

Run the worker tests from the repository root:

```sh
BINARY_STUDIO_ANGR_PYTHON="$HOME/.binary-studio/engines/angr/bin/python"
"$BINARY_STUDIO_ANGR_PYTHON" -m unittest discover -s tests/python -v
```

The full real matrix requires the existing generated samples from
`scripts/generate-samples.sh` and `scripts/generate-cross-samples.sh`; missing
samples fail instead of silently skipping the installed angr integration.
The portable detection self-test needs no compiler: `fixture.py` generates a
small project-owned ELF containing hand-encoded AMD64 branch/return code.

See `docs/ANGR_WORKER_PROTOCOL.md` and `docs/ANGR_ENGINE.md` for limits, actual
interfaces, verified samples, and remaining limitations.
