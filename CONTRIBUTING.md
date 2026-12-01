# Contributing

- Open an issue before a large change.
- Write the failing test first, then the smallest fix.
- Keep the safety model: no new request type, exploitation or crawling without discussion.
- No runtime dependencies.
- State any AI assistance in the pull request and be able to explain every line.

```sh
pip install -e . ruff==0.17.6 mypy==2.4.1 bandit==1.9.4
python -W error::ResourceWarning -m unittest
ruff check src tests examples
ruff format --check src tests examples
mypy src
bandit -q -r src
```

How the code is organised: [docs/architecture.md](docs/architecture.md). Open starter tasks:
[docs/exercises.md](docs/exercises.md). Security problems: see [SECURITY.md](SECURITY.md).
