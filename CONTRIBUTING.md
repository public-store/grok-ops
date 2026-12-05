# Contributing

Thanks for helping improve grok-ops!

## Development setup

```bash
git clone https://github.com/public-store/grok-ops.git
cd grok-ops
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

## Guidelines

- Runtime code must stay **standard-library only** — that is a core feature.
- Every new heuristic rule needs: a pattern, a root cause, fix steps, and a
  parametrized test case in `tests/test_heuristics.py`.
- Keep commits small and descriptive; run `pytest -q` before pushing.
- For the Grok client, never log or print the API key.

## Reporting issues

Include the grok-ops version, your Python version, and (redacted) log lines
that reproduce the problem.
