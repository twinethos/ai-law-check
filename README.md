# TwinEthos AI Law Check

For chat and building: sign in with GitHub, ask which AI laws apply, review your app, guards to add.

This action asks the hosted TwinEthos MCP server (`https://api.twinethos.com/mcp`) which controls apply to the AI integration patterns
and markets your workflow names, and writes them to the job summary: the controls ranked as TwinEthos's build plan
ranks them, each with the guard to build and its rules (citation, lane and the date it applies from, each rule linked
to its TwinEthos page and the official text), the obligations that start applying in the next 90 days, the data date
and the not-legal-advice notice. With `sarif: true` it also writes a SARIF 2.1.0 file for code scanning.

It sends the server only the inputs below and your API key. It never reads or sends your repository's code: it is a
review prompt for your team or your coding agent, not a scan and not a verdict on the code.

## Usage

Sign in with GitHub at https://api.twinethos.com/account and create a key. The page shows the key once: store it as a repository secret
named `TWINETHOS_API_KEY` (Settings, Secrets and variables, Actions). Anyone who can run the repository's workflows uses that
key; you can revoke it on the same page at any time.

```yaml
name: AI-law check
on:
  pull_request:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  twinethos:
    runs-on: ubuntu-latest
    steps:
      - uses: twinethos/ai-law-check@v1
        with:
          api-key: ${{ secrets.TWINETHOS_API_KEY }}
          patterns: chat, rag
          jurisdictions: US, EU
```

The summary appears on the run's page. By default the step never fails on what applies (`fail-on: none`); with
`fail-on: in-force` it fails when a control with binding law in force applies (a prompt to review it, not a finding
of non-compliance). To see the rules in code scanning as well, add `sarif: true` and upload the file
(the job then needs `security-events: write`):

```yaml
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: twinethos/ai-law-check@v1
        with:
          api-key: ${{ secrets.TWINETHOS_API_KEY }}
          patterns: chat
          sarif: true
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: twinethos.sarif
          category: twinethos
```

Each SARIF result is one rule: its id, its lane (binding law in force is a warning, every other lane a note) and
citation, and the guard to build. Results point at the workflow file, since the action reads no code.

## How it works

TwinEthos MCP provides your coding agent with technology signals related to AI laws, what rules apply and the suggested guards your code should have. You can use TwinEthos tools during design, code development, QA tests or code level audits.

TwinEthos MCP serves the context data layer, read-only: the same question gets the same rules from the same data. They return what to look for in code: file globs, SDK calls, data flows, settings and missing artifacts. TwinEthos never receives your code.

## Choosing the patterns

- chat: a model answers people in a conversation (a chat UI, a messages list sent to a chat or messages API, a support bot).
- agentic: the model calls tools or functions, plans steps, or acts on systems (tool or function definitions, an agent framework, code that runs the action the model chose).
- rag: documents are retrieved and put into the prompt (a vector store or search index query feeding the model).
- embeddings: the app computes or stores embeddings (embedding API calls, a vector database), with or without retrieval.
- decision_pipeline: model output decides, ranks or scores something about a person (hiring, credit, insurance, housing, health, education, eligibility, approvals, account suspension).
- classification: the model labels or scores content or people (moderation, sentiment, fraud or risk scores, face or voice recognition, age estimation).
- content_generation: the app makes images, audio, voice, video or text that others will see (image or speech generation, synthetic media, generated marketing or posts).
- recommendation: the model ranks or personalizes what people see (feeds, product or content recommendations, search ranking).

## Inputs

| Input | Required | Default | What it is |
| --- | --- | --- | --- |
| `api-key` | yes |  | A TwinEthos API key, from the repository secret `TWINETHOS_API_KEY`. To get one, sign in with GitHub at https://api.twinethos.com/account and create a key. |
| `patterns` | no |  | The app's AI integration patterns, comma- or newline-separated: chat, rag, agentic, decision_pipeline, content_generation, classification, recommendation, embeddings. Leave empty for every rule for the jurisdictions. |
| `jurisdictions` | no | `US` | Where the app's users are: ISO codes such as US, US-CA, EU, DE, GB, comma-separated. |
| `sectors` | no |  | The app's sectors (healthcare, employment, lending, insurance, housing, education, government and so on), comma-separated. Left empty, rules for any sector are listed and the sector-only rules counted; "all" lists every sector. |
| `conditions` | no |  | Only these controls (cond.* ids from an earlier summary), comma-separated. |
| `fail-on` | no | `none` | none (the default): the step never fails on what applies. in-force: the step fails when a control with binding law in force applies (a prompt to review it, not a finding of non-compliance). |
| `sarif` | no | `false` | true to also write a SARIF 2.1.0 file for github/codeql-action/upload-sarif. |
| `sarif-file` | no | `twinethos.sarif` | Where to write the SARIF file, relative to the workspace (a path that leads outside the workspace is refused). |
| `server-url` | no | `https://api.twinethos.com/mcp` | The TwinEthos MCP server. Leave the default; for testing only. Only an https:// address on twinethos.com or one of its subdomains is accepted (http:// only for localhost, 127.0.0.1 and [::1]), and no redirect is followed, so the API key goes nowhere else. |

## Outputs

| Output | What it is |
| --- | --- |
| `controls` | How many controls (one guard each) apply. |
| `in-force` | How many of them have binding law in force in the jurisdictions asked for. |
| `data-as-of` | The date of the TwinEthos data the answer came from (YYYY-MM-DD). |
| `sarif-file` | The SARIF file written, when sarif is true. |

## Limits

Each API key has a per-minute rate limit; the action retries a refused call a few times, then stops with a message. A
large check (no patterns, many markets) makes more calls: narrow it with `patterns`, `sectors` or `conditions`.

## Links

- [Quickstart](https://www.twinethos.com/docs/quickstart/)
- [How to use TwinEthos](https://www.twinethos.com/docs/how-to-use/)
- [Terms](https://www.twinethos.com/terms/)
- [Privacy](https://www.twinethos.com/terms/#privacy)

## Not legal advice

Informational data only — not legal advice. Rules are not reviewed by a lawyer one by one (the terms and this notice cover the data); recommended guardrails (tier recommended_guardrail) are TwinEthos's opinion, not law. Detection findings are evidence, not legal conclusions. Terms: https://www.twinethos.com/terms/

© FloatingKey LLC. The files in this repository (the action's metadata, script and README) are under the MIT
licence (`LICENSE`); the TwinEthos server and data it connects to are not covered, and are provided under the
[TwinEthos Terms](https://www.twinethos.com/terms/).
