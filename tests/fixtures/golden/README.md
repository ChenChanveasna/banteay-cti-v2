# Golden files

Recorded source responses, replayed offline so adapter parsing can be tested
without a network, an API key, or a quota.

## Provenance matters here

Each file says in `_meta` whether it is:

* `recorded`  - a real response captured from the live API with
  `scripts/record_golden.py`, with any API key scrubbed. Trustworthy as
  evidence of what the source actually returns.
* `constructed` - hand-built to match the source's *documented* schema.
  Useful for exercising a parser, but it is NOT evidence that the live API
  behaves this way.

That distinction is not pedantry. In the previous build a fix was verified
against a synthetic page built to match the hypothesis, shipped, and the
exact same bug reappeared on the next live run - because the synthetic
sample encoded the assumption instead of testing it.

All addresses in constructed fixtures are RFC 5737 documentation ranges and
all domains are RFC 2606 reserved names, so no fixture can ever be mistaken
for a real indicator.

## Recording a real one

    python scripts/record_golden.py virustotal ip 8.8.8.8

Writes `<source>_<type>_<value>.json` with `_meta.kind = "recorded"`.
