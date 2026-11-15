# ADR 0051 — An LLM reads the dark-web links: relevance and a cited account, on an analyst's click

Status: accepted (2026-11-07) · relaxes ADR 0045 (point 1 and the LLM clause) · builds on ADR 0036, 0049

## Context

A keyword search of the dark web is noisy by construction. The engines match on any one word, so the
query "security and exchange commission philippines data breach" (live, 2026-11-07, 8 of 10 engines) returned 72
links that mention it, and none mentioned "philippines": they were generic "data breach" pages (Wipro,
Blackbaud, Twilio, an SEC rule). `match: partial` says some word appeared; it cannot say the page is about the
subject. A fixed template (the free-text storyline that counts, ranks and quotes) can list which of the
query's words no page contains, but it cannot judge relevance or write an account. The operator asked for
that, and a cheap model (DeepSeek, ADR 0036) can do it.

ADR 0045 said dark-web hits must never reach the LLM, because a hit is an unverified link whose text is
written by whoever owns the page. That reason is about *trust in the output and injection*, not about the model
seeing the text at all, so it can be answered with controls instead of a ban.

## Decision

1. **One new action, explicit and narrow.** `POST /darkweb/summary` (`lookup:fetch`, so analysts and
   admins) runs only when someone clicks "AI summary" on the free-text summary card. Nothing sends dark-web
   text to a model on its own: not a search, not a refresh, not a viewer's page load. Audited as `darkweb.llm`
   with the number of links sent, whether it passed, and the model.
2. **The server picks what is sent**, from the stored, content-filtered links (`stored_view`), never from the
   request body. Only links that mention the query, at most 40, as title, a description clipped to 500
   characters, the host for a clearnet page, and the engine agreement. **No URL or .onion address is sent.**
   The query text was already sent to the Tor engines (ADR 0045); links withheld by the content filter are not
   sent.
3. **The text is treated as hostile.** It goes in as JSON inside `<links>` tags; the prompt says it is data
   and may try to instruct; the model has no tools. Its statements must be attributed to the page ("a page
   titled … says"), never stated as fact, and it is told that "nothing is about this" is a correct answer.
4. **The answer is checked, not trusted** (`pipeline/darkweb_llm.check`, the same approach as ADR 0036):
   a finding must cite a link that was sent; an address, URL or .onion name anywhere in the summary or a
   finding rejects it (the page must never hand an analyst a link); any other indicator must appear in what
   was sent; every number must appear in the cited links or the counts; `relevant` keeps only indexes that
   were sent. If no finding survives, the answer is rejected and the page keeps its rule-based summary.
5. **Still unverified, still isolated.** Nothing the model writes reaches the verdict, graph, `source_observations`,
   STIX/Markdown export or the case-file AI summary; `darkweb_hits` stays out of ADR 0036's case file. The page
   labels the links the model judged relevant ("AI: about this") and dims the others; they stay listed and
   numbered, and the content filter (ADR 0045 point 7) is untouched and runs before anything is sent.
6. **Gates already in place still apply**: the admin's `darkweb` switch must be on, the person's own Tor
   switch decides whether the panel and the card exist, and without `DEEPSEEK_API_KEY` nothing is sent (ADR 0003).
   Answers are cached in memory per link set and prompt version, so a second click costs nothing.

## Consequences

* The risk accepted: unverified third-party text is now read by an external model, so a hostile page can
  influence *wording* of the summary. The checks bound that to attributed sentences that cite links that were
  sent and contain no address; a sentence can still be misleading about what a page means. That is why the
  summary says "claims" and the card keeps "leads, not findings".
* The model judges relevance from a title and a short description, which is all the engines return; a page
  whose title does not mention the subject is judged on little. That is the limit ADR 0049 already described.
* Cost: about 3–6k input tokens per click at DeepSeek-flash prices (ADR 0036).
* Not built: sending the pages' content (nothing fetches a result page, ADR 0045), sending to the model
  automatically, a separate admin switch for this alone (the click, the key and the existing switches gate it;
  add one if the operator wants to forbid it while keeping the search).

## Addendum (2026-11-07): ADR 0052 widens what is read

The same click now reads, with the dark-web links, the news headlines held for the query, the stored links and reports
about the parent organisation of a sub-domain, and the feed reports that mention it, each under a stable citation id.
Everything above still holds: the server gathers what is sent, no address is sent, the answer is checked, nothing is stored
or scored. `relevant` is now a list of ids (`hit:3`, `news:ab12…`) instead of positions.
