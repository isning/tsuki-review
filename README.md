# Tsuki Review Runner

Central GitHub Actions runner repository for **Tsuki Review** (`tsukiassistant[bot]`),
powered by [Alibaba OpenCodeReview](https://github.com/alibaba/open-code-review).

## How It Works

1. `TsukiAssistant` GitHub App delivers PR / comment webhooks to the webhook dispatcher.
2. The dispatcher verifies the webhook HMAC, creates an `in_progress` Check Run
   (`Tsuki Review`) on the target PR, and triggers `.github/workflows/review.yml`
   via `workflow_dispatch` with an **AES-256-GCM encrypted envelope**.
3. GitHub's `ubuntu-latest` runner decrypts the envelope in memory, mints a
   single-repository installation token, clones the target PR over GitHub's
   internal network, runs the cached SHA-256-verified OpenCodeReview CLI through
   a local loopback SSE-to-JSON streaming adapter against the configured
   OpenAI-compatible endpoint, posts a native GitHub PR Review with one-click
   `suggestion` blocks, and completes the Check Run.
4. Repository-level review rules are loaded natively from `<repo>/.opencodereview/`
   (`rule.json` plus any referenced `.md` / `.txt` / `.markdown` rule files) pinned
   strictly to the target base branch, without non-official severity rubric
   overrides or artificial nit caps.
5. When the target repository is **private**, identifiers are masked with
   `::add-mask::` and console logs are silenced so public Actions run logs never
   expose private repository names, file paths, code snippets, or review output.

## Required Repository Secrets

| Type | Name | Description |
|---|---|---|
| Secret | `TSUKI_APP_PRIVATE_KEY` | PEM private key of the `tsukiassistant` GitHub App |
| Secret | `OCR_LLM_URL` | Upstream OpenAI-compatible API base URL |
| Secret | `OCR_LLM_API_KEY` | Upstream LLM API bearer token |
| Secret (or Variable) | `OCR_LLM_MODEL` | Model identifier (defaults to `group/code-review`) |
| Variable (or Secret) | `TSUKI_APP_ID` | Numeric App ID of `tsukiassistant` |

Optional Repository Variables: `OCR_LLM_PROTOCOL` (`openai`),
`OCR_LLM_EXTRA_BODY` (`{"reasoning_effort":"high"}`), `OCR_LANGUAGE` (`Chinese`),
`OCR_CONCURRENCY` (`2`), `OCR_EFFORT` (`high`), `OCR_ANALYSIS` (`true`),
`OCR_ANALYSIS_MAX_TOKENS_BUDGET` (unlimited by default), `OCR_MAX_TOKENS_BUDGET` (unlimited by default),
`OCR_TASK_TIMEOUT` (`0`, unlimited per-subtask timeout within the 360-minute Actions job maximum),
`OCR_LLM_TIMEOUT` (`3600`), `OCR_ROUTE_SEVERITY_BELOW` (`""`), `OCR_ROUTE_CATEGORIES` (`""`),
`OCR_INCLUDE` (`""`), `OCR_EXCLUDE` (`""`).

## Required GitHub App Permissions (`tsukiassistant`)

- **Repository permissions**:
  - `Contents`: Read-only
  - `Pull requests`: Read and write
  - `Issues`: Read and write
  - `Checks`: Read and write
  - `Actions`: Read and write
- **Installed repositories**: this runner repository + all target repositories.
