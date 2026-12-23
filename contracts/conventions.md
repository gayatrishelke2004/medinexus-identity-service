# Conventions shared by every service

Read this first, then the OpenAPI file of the service you are building. Items marked **[A]** are assumptions, listed with reasons in `assumptions-and-contradictions.md`.

## 1. Services

| Service | Repository | Local port | PostgreSQL schema | URL variable used by callers |
|---|---|---|---|---|
| Identity | `medinexus-identity-service` | 8001 | `identity` | `IDENTITY_URL` |
| Document | `medinexus-document-service` | 8002 | `documents` | `DOCUMENT_URL` |
| Knowledge | `medinexus-knowledge-service` | 8003 | none, uses Azure AI Search | `KNOWLEDGE_URL` |
| Agent Orchestration | `medinexus-orchestration-service` | 8004 | `chat` | `ORCHESTRATION_URL` |
| Workflow | `medinexus-workflow-service` | 8005 | `workflow` | `WORKFLOW_URL` |
| Audit & Evaluation | `medinexus-audit-service` | 8006 | `audit` | `AUDIT_URL` |
| Mock payer (inside the Workflow repository) | | 8010 | none | `PAYER_MOCK_URL` |
| Frontend | `medinexus-frontend` | 5173 | | `VITE_API_BASE_URL` is the gateway |

- All business paths start with `/api/v1`. The gateway forwards paths unchanged. `/health` and `/ready` sit at the root and are not exposed.
- No service reads another service's database, blob container or search index.
- Allowed service-to-service calls: Orchestration → Knowledge, Document, Workflow; Knowledge → Document (text only) **[A]**; Document → Knowledge (index calls); Workflow → mock payer. Nothing else.
- `x-permission` on each operation names the permission a user needs. `x-callers` says who may call: `user` means a person through the gateway, any other value is a service.

## 2. Roles and permissions

Each user has exactly one role. The slug is the Entra app role value and the value in the token.

| Role | Slug |
|---|---|
| Doctor / nurse | `clinician` |
| Medical researcher | `medical_researcher` |
| Claims / billing staff | `claims_staff` |
| Authorization coordinator | `authorization_coordinator` |
| Knowledge manager | `knowledge_manager` |
| Reviewer / admin | `reviewer_admin` |

| Permission | `clinician` | `medical_researcher` | `claims_staff` | `authorization_coordinator` | `knowledge_manager` | `reviewer_admin` |
|---|---|---|---|---|---|---|
| `chat.use` | Yes | Yes | Yes | Yes | Yes | Yes |
| `research.use` | Yes | Yes | No | No | Yes | Yes |
| `documents.upload` | No | No | Yes | Yes | Yes | Yes |
| `cases.manage` | No | No | Yes | Yes | No | Yes |
| `approvals.decide` | No | No | No | No | No | Yes |
| `users.manage` | No | No | No | No | No | Yes |
| `documents.publish` | No | No | No | No | Yes | Yes |
| `gaps.review` | No | No | No | No | Yes | Yes |
| `audit.read` | No | No | No | No | No | Yes |
| `evaluations.read` | No | No | No | No | No | Yes |

The first six permissions are the six columns of the requirements' role matrix. The last four are derived from the role descriptions **[A]**. Services map role to permissions in code from this table; they do not call Identity for it.

Search index access: `guidelines` needs `chat.use`, `research` needs `research.use`, `payer_rules` needs `cases.manage`.

## 3. Tokens

One Entra app registration, `medinexus-api`, stands for all six services, so one audience works everywhere **[A]**. Every service validates every token itself, even behind the gateway: RS256 signature from the JWKS, `iss`, `aud`, `exp`, `nbf`, `tid`, with 60 seconds of clock skew.

| Claim | User token | Service token (managed identity) |
|---|---|---|
| `iss` | `https://login.microsoftonline.com/<tenant>/v2.0` | same |
| `aud` | client ID of `medinexus-api` (`ENTRA_AUDIENCE`) | same |
| `tid` | tenant ID | same |
| `oid` | **the user ID used in every database and event** | object ID of the calling service |
| `scp` | contains `access_as_user` | absent |
| `roles` | exactly one role slug | `["Service.Internal"]` |
| `azp` | the frontend's client ID | the calling service's client ID |
| `name`, `preferred_username` | display only, never for authorization | absent |

- A token with `scp` is a user token. A token without `scp` and with the `Service.Internal` role is a service token.
- A user token with no MediNexus role, or with more than one, is 403 `role_missing`.
- Check `azp` of service tokens against `ALLOWED_SERVICE_CLIENTS` (`orchestration=<client id>,knowledge=<client id>`), then against the operation's `x-callers`.

**Calling on behalf of a user.** A managed identity token has no user role, so the caller sends both: `Authorization: Bearer <service token>` and `X-MediNexus-User-Token: <the user's original token>`. The callee validates both and applies the *user's* permission and visibility rules. The header is refused (403 `caller_not_allowed`) when `Authorization` is not a service token. The gateway strips it from outside requests. If it is missing on an operation with an `x-permission`, answer 403 `user_context_required`, except for the calls below.

Calls made with only a service token: Knowledge → Document `getDocumentText`; Document → Knowledge index operations; Orchestration → Workflow `createApproval` (takes `requested_by` in the body). A run that resumes after an approval has no user token, so it must not make user-scoped calls.

**Role changes.** The token is what counts at request time. `PATCH /users/{id}/role` updates PostgreSQL and then the Entra app role assignment, so the new role takes effect with the user's next token.

**Deactivated users.** Identity checks `is_active` on every call and refuses a deactivated person at once with 403 `user_deactivated`. The other services do not ask Identity, so they accept that person's current token until it expires. No new token carries a MediNexus role **[A]**.

**Local development.** With `AUTH_MODE=dev`, Identity offers `POST /api/v1/dev/token`. It signs a token with the same claims, and other services point `AUTH_JWKS_URL` at `/api/v1/dev/jwks` and set `AUTH_ISSUER=medinexus-dev`. Validation code is the same in both modes. For local service tokens each service signs nothing itself: it sends `DEV_SERVICE_TOKEN`, which `python -m app.dev_service_token <service>` in the Identity repository prints. Services must refuse to start with `AUTH_MODE=dev` when `ENVIRONMENT=production`.

Every service uses the same local values, and `.env.example` carries them:

```
AUTH_MODE=dev
ENTRA_TENANT_ID=00000000-0000-4000-8000-000000000001
ENTRA_AUDIENCE=00000000-0000-4000-8000-000000000002
AUTH_ISSUER=medinexus-dev
AUTH_JWKS_URL=http://localhost:8001/api/v1/dev/jwks
```

**Local events without Service Bus.** When `AUTH_MODE=dev` and `SERVICEBUS_CONNECTION` is empty, events travel over HTTP. If either condition is not met, services use Service Bus and the route below does not exist. The event envelope, outbox, inbox and handlers are the same in both modes; only the transport differs.

*Route.* Every service that receives events (Document, Knowledge, Orchestration, Audit) serves `POST /api/v1/dev/events`. It takes one CloudEvents envelope, the same JSON that would be the Service Bus body, as `application/cloudevents+json` or `application/json`. Register it with `include_in_schema=False`: it is not in the OpenAPI contracts or `gateway-routes.yaml`.

*Token.* The publisher sends `Authorization: Bearer <its own DEV_SERVICE_TOKEN>` and `X-Correlation-ID` equal to the envelope's `correlationid`. It sends no user token. The dev service token has the claims of a service token in the table above, with `azp` set to `dev-<service>`, for example `dev-document`. The consumer runs its normal token validation, looks up `azp` in `ALLOWED_SERVICE_CLIENTS`, and requires that service to be the one in the envelope's `source` (`/medinexus/<service>`) and a sender of that event type in section 7. So for local work:

| Consumer | `ALLOWED_SERVICE_CLIENTS` must include |
|---|---|
| Document | `document=dev-document` |
| Knowledge | `document=dev-document` |
| Orchestration | `workflow=dev-workflow` |
| Audit | `identity=dev-identity,document=dev-document,knowledge=dev-knowledge,orchestration=dev-orchestration,workflow=dev-workflow` |

These entries are in addition to the services that call the consumer's normal API.

*Response.* Errors use the `Problem` shape.

| Status | When | Publisher does |
|---|---|---|
| 202, empty body | Handled, or stored so that it survives a restart. Also for a duplicate, and for an event the consumer ignores by rule, such as `purpose=case` in Knowledge. | Counts it as delivered |
| 401 `token_*` | Bad token | Retries |
| 403 `caller_not_allowed` | User token, unknown `azp`, or `source` and event type do not fit the token | Does not retry |
| 404 | Consumer is not in local event mode | Retries |
| 422 `validation_error` | Envelope or data fails its schema, or this service does not receive that type | Does not retry |
| 429, 5xx, or no connection | Temporary | Retries |

Answer within 10 seconds. Longer work (OCR, indexing) runs after the 202: first store what is needed to continue, and pick up unfinished work at startup. Document uses the version's `processing_status`, Knowledge a `queued` entry in its index state.

*Publisher.* `DEV_EVENT_TARGETS` holds base URLs by consumer, and the same value works for every service:

`DEV_EVENT_TARGETS=document=http://localhost:8002,knowledge=http://localhost:8003,orchestration=http://localhost:8004,audit=http://localhost:8006`

Which consumers get an event comes from section 7, never from configuration. A consumer missing from the list is skipped with one warning at startup, so a developer can run only some services. Set `published_at` once every listed consumer has answered 202; after a partial failure, send to all of them again, since consumers ignore duplicates. Retry after 1, 2, 4 and 8 seconds (5 attempts in total, counted in `attempts`), then log an error and leave the row unpublished, which stands in for the dead-letter queue. A 403 or 422 goes there at once. At startup, reset `attempts` on unpublished rows to try once more. Knowledge has no outbox and retries in memory. Document may hand `document.uploaded` to its own worker in process instead of posting to itself.

## 4. Headers and correlation ID

| Header | Rule |
|---|---|
| `X-Correlation-ID` | UUID. The gateway creates it; a service creates one if it is absent or invalid. Echo it on every response, send it on every call, put it in `correlationid` of every event, in every log line, on the OpenTelemetry span as `medinexus.correlation_id` and in Langfuse trace metadata. |
| `traceparent` | W3C trace context, handled by OpenTelemetry. Also copied into events. |
| `Idempotency-Key` | UUID, on the operations that list it. Same key and body replays the first response for 24 hours; same key with another body is 409 `idempotency_conflict`. |
| `Retry-After` | Seconds, on 429 and 503. |

A run keeps the correlation ID of the `POST /chat` that started it, also after an approval pause.

Timeouts for service calls: 2 s connect, 10 s read (`/search` 5 s). Retry at most twice, with exponential backoff and jitter, only on connection errors, 429, 502 and 503, and only for GET or when an `Idempotency-Key` is sent. `POST /search` is safe to retry.

## 5. JSON

- UTF-8, `snake_case` names, enum values in lower snake case.
- IDs are UUID strings. The exceptions are `payer_id` and `chunk_id`.
- Times are RFC 3339 in UTC ending in `Z`; dates are `YYYY-MM-DD`. Money is a decimal string plus an ISO 4217 currency.
- A field listed as required is always present; "no value" is `null`, not a missing key.
- Request bodies refuse unknown fields (422). Readers of responses and events ignore unknown fields, so adding a field is not a breaking change.
- Lists return `{"items": [...], "next_cursor": null}`. The cursor is opaque. Default 25, at most 100.
- PATCH changes only the fields sent.
- Editing claims and authorizations needs the current `row_version`.

## 6. Errors

Every error is `application/problem+json` (RFC 9457) in the `Problem` shape. FastAPI's default 422 and 404 bodies must be replaced.

```json
{"type": "urn:medinexus:problem:validation_error", "title": "Validation failed", "status": 422,
 "code": "validation_error", "detail": "1 field is invalid", "instance": "/api/v1/claims",
 "correlation_id": "99999999-8888-4777-8666-555555555555",
 "errors": [{"field": "patient.member_id", "message": "Field required"}]}
```

| Status | Codes |
|---|---|
| 400 | `bad_request` |
| 401 | `token_missing`, `token_invalid`, `token_expired` |
| 403 | `permission_denied`, `role_missing`, `user_deactivated`, `caller_not_allowed`, `user_context_required`, `index_not_allowed`, `own_request` |
| 404 | `not_found` (also when the item exists but the caller may not see it) |
| 409 | `invalid_state`, `stale_version`, `idempotency_conflict`, `run_in_progress`, `stream_expired`, `already_exists`, `already_decided`, `cannot_change_own_role`, `last_admin` |
| 413 / 415 | `file_too_large` / `unsupported_file_type` |
| 422 | `validation_error` |
| 429 | `rate_limited` |
| 500 | `internal_error` |
| 502 / 503 | `upstream_error` / `unavailable` |

`internal_error` is for unexpected errors: a catch-all handler logs the exception with the correlation ID and returns the `Problem` shape with a fixed `detail`. Any operation can return it, so the OpenAPI files do not list 500 per operation. `run.failed` uses the same code.

`detail` never holds patient data, stack traces or names of internal hosts.

## 7. Events

- One Service Bus topic per event type, named exactly like the type. Subscriptions are named after the consumer (`knowledge`, `audit`, ...).
- The body is a CloudEvents 1.0 JSON envelope; schemas in `events/`, valid samples in `events/examples/`. Service Bus `message_id` = `id`, `correlation_id` = `correlationid`, `subject` = `type`.

| Event | Sent by | Received by | In the requirements? |
|---|---|---|---|
| `document.uploaded` | document | document | Yes |
| `document.processed` | document | knowledge | Yes |
| `document.updated` | document | knowledge | No, added **[A]** |
| `chat.completed` | orchestration | audit | Yes |
| `approval.requested` | workflow | audit | Yes |
| `approval.decided` | workflow | orchestration, audit | Yes |
| `knowledge.gap` | orchestration | audit | Yes |
| `audit.recorded` | any service | audit | No, added **[A]** |

- **Sending:** write the event to `outbox_events` in the same transaction as the change; a relay publishes it. Knowledge has no database, so it publishes `audit.recorded` directly.
- **Receiving:** at least once, in any order. Handlers are idempotent through `inbox_events`. Knowledge uses fixed chunk keys and the `revision` number instead.
- **Failure:** complete only after the work is stored. Subscriptions have `max_delivery_count` 5, then the dead-letter queue. A body that fails its schema is dead-lettered at once.
- Keep a message under 200 KB, since the Standard tier's limit is 256 KB. Never put a file or raw document text in an event.
- No patient identifiers in events: question, answer, contexts and comments are masked first.
- A breaking change gets a new `dataschema` ending in `:2` on a new topic `<type>.v2`.

## 8. Answer stream (SSE)

1. `POST /api/v1/chat` returns 202 with `run_id` and `stream_url`.
2. `GET <stream_url>` with the `Authorization` header and `Accept: text/event-stream`. Use a fetch-based client, because the browser's `EventSource` cannot send headers.
3. Each event has `id` (1, 2, 3... per run), `event` (the name) and one `data` line of JSON. Payloads: `sse/sse-events.schema.json`; a full example: `sse/example-stream.txt`.

| Event | Data besides `run_id`, `chat_id`, `seq`, `at` | Meaning |
|---|---|---|
| `run.started` | none | The run began. |
| `plan.created` | `steps` | The orchestrator's plan, for a progress list. |
| `step.started` | `step_id`, `agent`, `label` | Progress of one agent step. |
| `step.completed` | `step_id`, `agent`, `status`, `duration_ms` | Progress of one agent step. |
| `answer.delta` | `message_id`, `text` | Text to append. Sent only after the Verification agent has passed it. |
| `citation.added` | `message_id`, `citation` | Always sent before the first delta that uses its marker. |
| `card.added` | `message_id`, `card` | A structured result to show under the answer. |
| `answer.completed` | `message` | The stored message. Replace the accumulated text with it. |
| `run.paused` | `approval_id` | Terminal for this connection. A reviewer must decide; the run resumes later and can be streamed again. |
| `run.completed` | `outcome` | Terminal. |
| `run.failed` | `problem` | Terminal. Same body as an HTTP error. |
| `run.cancelled` | none | Terminal. |

- **Text is streamed only after verification (decided by Gayatri, 2026-12-23).** The Verification agent checks one statement or paragraph at a time, and only passed text becomes `answer.delta`. Unverified text never leaves the service, not even marked as provisional.
- `run.started` and the step events go out at once, so the user sees progress within the 3-second target.
- Send the comment line `: ping` every 15 seconds. The gateway may drop a connection that is idle for 4 minutes.
- Reconnect with `Last-Event-ID`; the service replays what was missed. Events stay in Redis for one hour after the last one.
- The server closes the connection after a terminal event, and the client must not reconnect by itself.
- After `run.paused`, the run continues when `approval.decided` arrives. Sequence numbers carry on. The client sees the change through `GET /chat/{chat_id}`.
- Response headers: `Cache-Control: no-store`, `X-Accel-Buffering: no`. Response buffering, caching and body logging are off for this route at the gateway, which cannot be the Consumption tier.

## 9. Approvals

- Draft until approved: every `clinical_output`, `claim` and `authorization` answer has `is_draft: true` and an approval.
- **What counts as a clinical output [A]:** an answer that draws a conclusion about a specific patient. General questions answered from guidelines, and evidence summaries, are `information` or `evidence_summary` and need no approval.
- Flow: Orchestration opens the case (`POST /claims`), posts agent findings (`/validations`), submits it (`/submit`), ends the stream with `run.paused`, and stops the run in LangGraph with an interrupt. On `approval.decided` it resumes.
- On resume it sets the original message's `is_draft` to false (only when approved) and its approval card's status, then adds a short assistant message with outcome `approved` or `rejected`. `cancelled` ends the run as cancelled without a new message.
- Agents use a service token, which can never decide an approval or send to a payer. Nobody decides a request they made themselves **[A]**.
- Case states: `draft` → `needs_information` or `ready` → `pending_approval` → `approved` or `rejected`; `approved` → `submitted_to_payer` → `closed`. An edit returns the case to `draft`.

## 10. Patient data and AI safety

- Synthetic or de-identified data only. PostgreSQL and the user's own screen may show it; prompts, embeddings, logs, traces, events and Langfuse may not.
- The service that calls the model masks the text first (Document, Knowledge, Orchestration, Audit). Placeholders are `[PATIENT_NAME_1]`, `[MEMBER_ID_1]`, `[DATE_OF_BIRTH_1]`, `[PHONE_1]`, `[EMAIL_1]`, `[ADDRESS_1]`, `[RECORD_NUMBER_1]`, numbered per value within a run. Orchestration keeps the mapping only in the memory of the process running the run, to fill placeholders in the draft shown to the user. It is never written to Redis, PostgreSQL, LangGraph checkpoints or logs.
- Because the mapping is lost when the process ends or the run pauses:
  - Fill placeholders and store the finished message, its cards and the Workflow case **before** the interrupt for approval.
  - A resumed run uses fixed text and stored records. It makes no model call and fills no earlier placeholder.
  - A run whose process dies is not continued from its checkpoint. It ends as `failed`, and the user can send the message again.
  - Placeholders mean something only within one run. Build chat history for a new run from the stored messages and mask it again; never reuse masked text from an earlier run.
- The Redis stream buffer does hold the text as the user sees it, identifiers included, for up to one hour, because reconnecting needs it.
- Document and web text goes into prompts as clearly delimited data. It never changes the plan, the tools or the user's permissions.
- Every prompt and answer passes Azure AI Content Safety.
- An answer with no supported statement is not shown: outcome `no_source` or `blocked`, with a `knowledge.gap` event.

## 11. Documents

- `purpose=knowledge` (guideline, sop, hospital_policy, research_paper, payer_policy) is versioned, published and indexed. `purpose=case` (everything else) belongs to a claim or authorization and is never indexed.
- Index by category: guideline, sop and hospital_policy → `guidelines`; research_paper → `research`; payer_policy → `payer_rules`.
- Publishing: upload → processed → indexed as `draft`, which search does not return → a knowledge manager publishes → `document.updated` marks it `approved` and the old version `superseded`. Search returns only `approved`.
- Canonical names for extracted fields: `patient_name`, `member_id`, `date_of_birth`, `sex`, `provider_name`, `provider_npi`, `facility_name`, `payer_name`, `admission_date`, `discharge_date`, `service_date`, `diagnosis_codes`, `procedure_codes` (both comma-separated), `diagnosis_text`, `procedure_text`, `invoice_number`, `total_amount`, `currency`, `document_date`, `test_name`, `test_result`. For knowledge documents: `issuing_body`, `publication_date`, `effective_date`, `version_label`, `authors`, `pmid`, `doi`.

## 12. Audit trail

Written from `chat.completed`, `approval.requested`, `approval.decided`, `knowledge.gap` and `audit.recorded`. Audited: every change of state, every opening of a case document or approval snapshot, and every 403. Ordinary reads are in OpenTelemetry only **[A]**. `action` is `<resource>.<past-tense verb>`, for example `document.uploaded`, `document.version_published`, `claim.updated`, `claim.sent_to_payer`, `access.denied`.
