# Deception Architect

Control can propose a synthetic exercise before the first alert. Run
`uv run python scripts/benchmark_local.py` to see the first topic in
`pre_traffic_plan` on a disposable loopback stack.

Set `ARCHITECT_MODE=local` on control for deterministic planning without
model calls. The default is `off`. Control checks at startup and once a minute.
`ARCHITECT_INTERVAL_HOURS` sets the minimum interval per persona from 1 to
168 hours, with a default of 6. SQLite retains the last 24 reviews per
persona independently of raw event retention.

Read the newest five reviews with the authenticated control endpoint
`GET /v1/deception-plans?limit=5` or management MCP tool
`list_deception_plans(limit=5)`. The limit accepts 1 through 24.
Review the suggested document, links and validation steps privately.
There is no publish operation. Plans leave the sensor and alerts unchanged.

## Interpreting a review

Control samples up to 2,000 events ingested in the previous 24 hours across
the store. A partial sample means older events were omitted by the cap.
For each document pair, starts count successful REST or MCP source previews.
Offers count those that actually listed the destination. A completion requires
the destination as the next successful preview in the same sensor, session
and revision context, observed later within the session idle window.

For example, four offers and zero completions make a useful test candidate.
Visitors may simply have stopped reading. Missing observations cannot establish
a defect or identify a visitor. With no traffic, local planning rotates through
unobserved topics. When every route has a completion, the review returns
`covered` without a draft or provider call.

## Optional model selection

Configure [the investigator provider](INVESTIGATOR.md) for OpenAI or Claude
and set `ARCHITECT_MODE=advisor`. This also enables that provider for alert
investigations. Both workers share `INVESTIGATOR_HOURLY_BUDGET`. Each due
review with gaps may reserve one call. Only fixed topic names and the three
counts for eligible routes enter the model prompt alongside fixed instructions
and choices. The model selects a topic and format. Control renders the draft
from trusted persona templates and accepts no generated document text.

A local draft is saved first. Status `local_reserved` indicates a pending
or interrupted call. Restarting control will not retry it within the interval.
A valid choice yields `complete`. With `budget_exhausted` or `provider_failed`
the local draft remains available. Local mode alone reports `local`.
