# Contributing to Decoyloom

Use a feature branch and synthetic fixtures. Keep visitor data, personal
identifiers, credentials and installation state out of issues, commits and CI.
For sensitive reports use [private disclosure](SECURITY.md). Configure your
GitHub no-reply address before committing if you want to keep your email private.

Run the following from the checkout on a dedicated Linux development host.

```sh
uv sync --frozen
uv run ruff check src tests scripts examples
uv run pytest -q
docker compose -f compose.yaml -f compose.internet.yaml config -q
uv run python scripts/benchmark_local.py --outage
```

The benchmark uses a disposable loopback stack. Keep the sensor isolated,
management private and every visitor operation synthetic. Include regression
tests, remaining limitations and the verification results in your pull request.
