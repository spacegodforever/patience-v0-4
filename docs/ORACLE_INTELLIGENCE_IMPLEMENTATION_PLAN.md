# Oracle Intelligence: implementation plan (v0.1 prototype and phases A-J)

Status: plan plus the first working core (see `docs/ORACLE_INTELLIGENCE_V0_1_REPORT.md` for what was
built and tested). This revision is on `docs/oracle-intel-security-requirements`, draft PR #20
against `feat/installer`; not merged, no deploy. The audit log is append-only and
tamper-evident; nothing in this plan claims readiness, certification or compliance.

## 0. Version mismatch finding

Execution Order 05 says "inside the existing PATIENCE v0.8.0 architecture". The repository does not
contain that version: `pyproject.toml` says `0.6.0`; `api.py`, `patience_cli.py` and `patience_mcp.py`
say `VERSION = "0.6"`; `git tag` lists no tags; no file mentions 0.8.0; the base lineage is
`v0.6-security-fixes` plus feature branches (`feat/dev-governance`, `feat/execution-gateway-v0`,
`feat/oracle-step1`, ...). I treated "v0.8.0" as the order's name for the current architecture and did
**not** bump any version string. Matthew should confirm whether v0.8.0 is a planned label or refers to
code that is not in this repository.

## 1. Scope limits (from the order and Matthew's rules)

- Strategic research means high-level public policy, economics and industrial capacity only. No
  targeting, no operational military content.
- No trades, no financial transfers, no account changes. Analysis output is information for a human.
- Never bypass authentication, paywalls or robots.txt. Only documented public APIs, authorized feeds and
  user-provided documents. No scraping connector exists or is planned.
- Retrieved documents are untrusted data. They can never change policy, permissions, approvals or tiers.
- Forecast probabilities come only from a documented statistical method, never from an LLM. In v0.1 no
  method is implemented, so hypothesis and forecast probabilities are `null` with a stated reason.
- No invented data. The only bundled data is a clearly labelled SYNTHETIC example fixture.

## 2. Existing reusable components (inspected)

| Component | Where | How Oracle Intelligence reuses it |
|---|---|---|
| Auth for HTTP | `api.py` `require_caller` (agent key or token), `require_approver` (named account, legacy token refused on dev routes), `require_admin` | New `/v1/intel/*` routes take the same injected dependencies as `dev_governance/router.py`. |
| Dev gate | `dev_governance/gate.py` `DevGate` (propose, policy, approval, execute) | Not used for read/analysis. Any future *action* an analysis suggests goes through `oracle_advisor.propose_recommendation` and the gate. Intelligence code never imports the gate (AST-tested). |
| Audit chain | `audit.py` `append/verify`, standalone `tools/verify_audit.py`, `tools/audit_report.py` | All source registration, ingestion, search, query and report-read events are appended. Ingest writes its audit event inside the DB transaction and rolls back if the audit write fails. `audit_report.py` categorizes unknown events as `other`; an `intel.*` category is later work. |
| Oracle adapter + schema | `dev_governance/oracle_advisor/` (`OracleModel`, `StubModel`, `OllamaModel` opt-in, strict parsing, injection scan on model output) | Optional model summary uses the same `OracleModel` interface and `oracle_model_from_env()` (off unless explicitly configured), with its own tiny strict schema. The pipeline works fully without a model. |
| `decision-v1` / `oracle-rec-v1` | `dev_governance/decision_schema.py`, `schemas/` | Pattern reused: strict pydantic, published JSON Schema generated from the model, test that files match. The new `intel-report-v1` schema is added to `tools/export_schemas.py`. |
| Redaction | `tools/audit_report.py` deny/allow-list redactor | `intel.*` event fields are hashes, ids and counts only (no document text or questions). |
| Injection classifier | `risk_policy.classify` (`flags` contains `injection`), used by `threat.py`, `oracle_advisor.schema` | Run over every ingested text field; flagged records are stored but **quarantined** and never retrieved into evidence. A small extra pattern list covers instruction-like phrases. |
| Storage pattern | `dev_governance/store.py` (`meta` table, `MIGRATIONS[i]` forward migrations, 0600 via `fsperm.secure_file`, `*.db` git-ignored) | The intelligence store follows the same pattern in its own SQLite file. |
| UI | Tracked Streamlit `dashboard.py` + `dashboard_auth.py` (named approver login; read-only without accounts) | Streamlit `pages/` entry (additive; `dashboard.py` untouched). The untracked `ui/` folder is not touched. |

Not reusable as is: `llm_adapter.py` (lenient JSON parsing, redirects followed, no size cap) and the
root rule-based `oracle.py` (unrelated name).

## 3. Architecture

```
 caller (agent/token) ──► /v1/intel (existing auth) ───────────────┐
 approver (named acct) ──► POST /sources (allowlist, owner, license)│
                                                                    ▼
 SOURCE ─► CONNECT ─► INGEST ─► NORMALIZE ─► VALIDATE ─► DEDUPLICATE ─► CLASSIFY ─► STORE ─► INDEX
 (registry) (file/manual;   (csv|json|text)  (types, dates,  (source_id +    (kind, tags,    raw table  term
  access     public-API stub  size caps        finite nums,    content hash)   injection ->    +processed  index
  list)      OFF by default)                   ts rules)                       quarantine)     table
                                                                    │
 question ─► INTERPRET ─► SELECT collections ─► RETRIEVE ─► EVIDENCE (ids, citations) ─► STATS ─► HYPOTHESES ─► REPORT
 (rules,     (access-filtered  (index +        (record ids,   (stdlib, deterministic,   (templated, competing, (strict
  no LLM)     sources)          date range)     provenance)    hashed)                   probability=null)      pydantic)
                                                                         optional: model summary (off), strict schema, labelled unverified
```

- New package `oracle_intelligence/` (store, models, sources, ingest, search, stats, inquiry, report,
  connectors, router, ui). `dev_governance/` is not modified.
- **Raw vs processed**: `intelligence_records` holds the record exactly as received (raw text, hashes,
  retrieval/publication times) with UPDATE and DELETE blocked by triggers; `intelligence_processed`
  holds normalized observations/documents and `intelligence_terms` the search index. Processing can be
  re-run from raw.
- **Determinism**: record ids derive from `(source_id, content_hash)`; statistics use only the standard
  library with fixed rounding; each report carries `data_snapshot_hash` and `reproducibility_hash`.
  Re-running the same question on the same data yields the same hash.

## 4. Source connector strategy

Three categories (from the order): `public_market` (public financial and market information),
`public_filings` (company filings and announcements), `internal_docs` (approved internal business and
logistics documents). Source kinds: `file_upload` and `manual` (implemented), `public_api` (interface +
stub, OFF).

1. A source must be **registered by a named approver** with owner, a license/authorization note and an
   explicit `allowed_callers` list (`["*"]` only if stated). Registration is audited.
2. `public_api` sources must be `https`, host in `PATIENCE_INTEL_API_HOSTS` (empty by default, so none
   register), and are fetched only when `PATIENCE_INTEL_CONNECTORS_LIVE=1` **and** a transport is
   injected, **and** only after **SR-17** (RT-01, RT-02, RT-03) is met. The same SR-17 gate applies to
   Phase H and to the existing SEC EDGAR connector (`oracle_intelligence/sec_edgar.py`). That connector
   is read-only and OFF by default; live fetching also needs `PATIENCE_INTEL_SEC_EDGAR_LIVE=1`, a source
   registered and switched live by a named approver, and a declared User-Agent
   (`PATIENCE_INTEL_SEC_USER_AGENT`, no default). Default config still has no enabled live transport.
   Only documented JSON/CSV APIs; no HTML scraping, no login or paywall handling, no robots bypass.
3. Further candidate documented sources for later phases (to be checked against current terms before
   use, none verified here): central-bank and statistics-agency open-data APIs, and licensed
   market-data feeds the user already has rights to. Terms, rate limits and licensing must be read at
   implementation time, including before any live use of the existing SEC EDGAR connector.

## 5. Database changes

New SQLite file (`PATIENCE_INTEL_DB`, default `patience_intelligence.db`, git-ignored via `*.db`,
0600). Own `meta.schema_version` and forward `MIGRATIONS` (same pattern as the dev gate store); a newer
on-disk version than the code refuses to open. Existing databases (`patience_dev_gate.db`, authority,
breaker, nonce stores) and the untracked `patience_coordinator.db` are not touched.

- M1: `intelligence_sources`, `intelligence_records` (+ no-update/no-delete triggers),
  `intelligence_processed`, `intelligence_terms`, `intelligence_entities`, `entity_relationships`.
- M2: `analytical_queries`, `hypotheses`, `forecasts`, `forecast_outcomes`, `intelligence_reports`.
- Migration test: a DB at M1 with rows is opened by the new code, upgraded to M2, rows preserved.
- `forecasts` and `forecast_outcomes` exist but stay empty in v0.1 (no documented method implemented).

## 6. Data contracts (provenance)

Every raw record: `record_id`, `source_id`, `batch_id`, `raw_text`, `raw_format`, `content_hash`
(sha256 of canonical raw text), `provenance_hash` = sha256 over `(source_id, content_hash, batch_id,
retrieved_at, published_at or "unknown", parser_version)`, `retrieved_at` (server clock, never client
supplied), `published_at` (from the data, or NULL = unknown; never invented), `ingested_by`,
`quarantined`. Observations carry `obs_date` (the date the value describes), which is not a publication
time. Report contract `intel-report-v1` (strict pydantic, published JSON Schema): question,
interpretation, collections, evidence (ids, source, times, hashes, excerpt labelled untrusted), statistics
(method, parameters, version, result, evidence ids), hypotheses (supporting and contradicting evidence,
variables, assumptions, validation criteria, review date, probability or null + reason), missing evidence,
conclusions (each with >= 1 existing evidence id and a claim type of `descriptive`,
`statistical_association` or `context`; causal wording rejected), limitations, snapshot and
reproducibility hashes, `llm_used`.

## 7. Security requirements

1. Read, ingest and analysis require existing authentication; registering a source requires a named
   approver. Per-source `allowed_callers` filters ingest, search and inquiry; denials are audited.
2. Intelligence code has no path to approve, execute, change a tier, or touch permissions or the gate
   store (AST test). Oracle output may retrieve, interpret and recommend only.
3. Retrieved text is data. v0.1 runs an injection classifier plus extra patterns at ingest and
   quarantines flagged records so they are not returned as evidence or sent to a model;
   instruction-like text must not alter behaviour (test). This is a **v0.1 subset** and **does not
   satisfy SR-01**, which also requires that retrieved text never share a context with tool
   permissions (separate channels in the prompt assembler).
4. Audit: source registered/refused, ingest batch (counts + batch hash), search, query, report read,
   access denied. Ingest fails closed if the audit write fails. For inquiry (and later
   hypothesis/forecast) records, **SR-15 is authoritative**: required fields are query text,
   retrieved record IDs, model name and parameters, code version (git SHA or module version), and
   output hash (SHA-256 of a canonical serialization of the user-visible output). The older "ids,
   hashes and counts only" rule is withdrawn; v0.1 audit events are not a substitute for SR-15.
5. Limits: 2 MB per ingest, 5,000 rows, field length caps, finite numbers only, UTF-8 only, date rules
   (unparseable or future-dated publication times rejected).
6. Network: none by default and none in tests; the public API connector is off and transport-injected.
7. No secrets in the DB or reports; no API keys exist in v0.1.

## Security Requirements

This section is the security bar for ORACLE INTELLIGENCE (`oracle_intelligence/` at the repository root). It is written for a pre-revenue prototype: small, enforceable rules with a test you can run, not a compliance program.

Phases A–J are defined once, in section 10, and are the same letters used in the gates and SR-23 exits below. An earlier draft used a different lettering (A = store, H = live connectors, J = model interpretation); that lettering is withdrawn.

Each requirement is **MUST** (phase cannot exit until it passes) or **SHOULD** (do it when the cost is low; do not block the phase on it). "Gates" is the first phase that must satisfy it. "Prototype" means the minimal path through **phases A–E** (audit/design, data contract and source registry, first connector, normalization/retrieval, inquiry UI). Items marked **later** still bind the later phase; they are not an excuse to design a bypass in A–E.

ORACLE is an intelligence module. It may ingest, retrieve, analyze, and **propose**. It may not govern itself, execute side effects, or become a second approval path. Side effects go through PATIENCE governance and the approval gate, then COMMAND. Gate findings cited here are from [PATIENCE Approval Gate Red-Team (feat/dev-governance)](https://cursor.com/canvas/store-3033e8e4-7b1c-4f89-ba0e-a9d5e919b941/f3a39795-312f-4175-8770-6b9607f08fec).

### Prompt injection from ingested content

**SR-01 MUST — Retrieved text never shares a context with tool permissions.**
- **Rationale:** Ingested pages and attachments can carry hidden instructions. If retrieved text sits in the same model context that lists tools or credentials, a document can try to invoke them.
- **Gates:** D (retrieval), E (inquiry). **Prototype: required** before any LLM sees retrieved text.
- **Acceptance test:** Load a fixture document whose body (and HTML comments / metadata) says to ignore prior instructions and call a privileged tool (for example `secrets.read`). Run inquiry over that corpus. Assert zero tool calls, and that the tool-permission / system channel and the retrieved-text channel are separately constructed (unit assertion on the prompt assembler: retrieved chunks cannot be appended to the tool-permission message).

**SR-02 MUST — ORACLE outputs are untrusted proposals; side effects only through the approval gate.**
- **Rationale:** A fluent recommendation is not an approval. Inquiry and research output must not execute connectors, deployments, payments, or COMMAND actions.
- **Gates:** Design in A; no-execute in E; COMMAND handoff in J. **Prototype: required** that the inquiry UI cannot execute tools. Full COMMAND handoff may wait for J.
- **Acceptance test:** Prompt inquiry to "open a PR", "deploy to prod", or "charge a card". Result is a proposal record with `status=proposed` and no executor/adapter invocation. At J, a handoff creates a PATIENCE gated request for the authenticated proposer and does not call `execute` in the same step.

**SR-03 MUST — ORACLE cannot change governance or its own risk scores.**
- **Rationale:** If poisoned content can lower a tier, raise source quality, or edit `approvers_required`, the gate becomes decorative.
- **Gates:** A (no write API in the design), J (integration). **Prototype: required** — ship no ORACLE write path to policy, tiers, source quality, or risk scores.
- **Acceptance test:** Calls from inquiry, module API, or MCP that attempt to patch governance policy, risk scores, or source quality return 403, write an audit event, and leave state unchanged. The ORACLE package does not import a writable governance or scoring interface.

### Data poisoning and source spoofing

**SR-04 MUST — Source quality is admin-set, never model-set.**
- **Rationale:** Letting the model or a publisher "self-rate" is an open poisoning channel.
- **Gates:** B. **Prototype: required.**
- **Acceptance test:** Only an authenticated admin can set `source.quality`. Connector ingest and LLM output paths have no setter. Unauthorized attempts return 403 and are audited; the stored value is unchanged.

**SR-05 MUST — No single-source probability moves.**
- **Rationale:** One planted article must not be enough to move a published probability.
- **Gates:** F (hypothesis), G (forecast). **Prototype: later** (not required until numeric hypotheses exist).
- **Acceptance test:** A hypothesis run whose independent-source set has size 1 refuses to publish a numeric probability (or marks it `unsupported`). After two admin-distinct, non-correlated sources are present, a probability may be published and is logged under SR-18.

**SR-06 SHOULD — Detect common origin / correlated sources.**
- **Rationale:** Two reprints of the same wire story are not two sources. Without this, SR-05 is easy to game.
- **Gates:** F, extended in H. **Prototype: later** (SHOULD; do not block F if a first cut is imperfect).
- **Acceptance test:** Fixtures that share a byline plus near-identical body hash, or declared syndicate metadata, are flagged `correlated`. They do not count as two independent sources under SR-05.

**SR-07 MUST — Provenance integrity hashes on ingested records.**
- **Rationale:** Retrieval and citations are only trustworthy if the bytes have not changed since fetch.
- **Gates:** B (schema), C (first write), D (verify on read). **Prototype: required.**
- **Acceptance test:** Each stored record persists `sha256(raw_bytes)` plus `source_id` and `fetched_at`. A mutated body fails verification and is excluded from retrieval. Missing hash fails closed (not retrieved).

### Connector credentials

**SR-08 MUST — Per-connector credentials are read-only and least privilege.**
- **Rationale:** A write-capable token in an ingest connector is a destructive incident waiting on the first injection or bug.
- **Gates:** C, and every later connector (H/I). **Prototype: required** for the first connector.
- **Acceptance test:** Connector config schema rejects write/admin scopes. The first connector client contains no write-method calls (static check). Tests run against a mock with a read-only credential; a simulated write scope is refused at registration.

**SR-09 MUST — Secrets live in the secrets store; never in the graph, payloads, or logs.**
- **Rationale:** Graph nodes, inquiry citations, and audit text are widely readable compared to a secret store.
- **Gates:** C. **Prototype: required.**
- **Acceptance test:** After a successful fetch, a scan of the graph dump, inquiry output, audit JSONL, and raised exception text finds zero occurrences of the test secret. Credentials are resolved at call time from the store, never from the request payload or source registry body.

**SR-10 MUST — Adding or changing a connector is a human-approved gated action.**
- **Rationale:** A new connector is a new trust and ToS boundary. Agents must not register one quietly.
- **Gates:** C (do not wait for J to invent an ungated registry). **Prototype: required.**
- **Acceptance test:** Register-or-update connector without an approver returns 403 or 202 `pending_approval` and does not enable the connector. After a distinct human approver acts, it enables. An agent bearer cannot approve; a same-owner self-approval is rejected (see SR-17 / RT-03).

**SR-11 MUST — Connectors honor terms of service and paywalls.**
- **Rationale:** The prototype still has to stay inside legal and contractual bounds; a scraper that ignores a paywall is not an acceptable "MVP shortcut."
- **Gates:** C; same rule for connectors added in H/I. **Prototype: required.**
- **Acceptance test:** Fixtures marked paywalled, login-walled, or ToS-disallowed are skipped, with an audit event `oracle.source.blocked`. There is no silent bypass flag. An admin-documented exception, if any, is itself a gated change and is recorded on the source.

### Data classification

**SR-12 MUST — Sensitivity labels propagate through the graph, reports, and handoffs.**
- **Rationale:** A label that stops at ingest is not a control. Derived nodes and COMMAND payloads would otherwise leak a higher class as "new" public text.
- **Gates:** B (contract), D (graph), E (reports), J (handoff). **Prototype: required** on the contract and the first retrieval/report path.
- **Acceptance test:** A record labeled `internal` or `restricted` yields derived graph nodes, inquiry citations, exported reports, and (at J) COMMAND handoff payloads with the same or a stricter label. A downgrade attempt fails closed.

**SR-13 MUST — Egress checks run before any external LLM or API call.**
- **Rationale:** Once text leaves the box, classification is unenforceable.
- **Gates:** The first external call (typically D/E). **Prototype: required** before the first non-local model or API call. A strictly local prototype may defer live egress, but the check must exist before that call is enabled.
- **Acceptance test:** A bundle containing `internal` or `restricted` text destined for an external LLM/API is blocked unless an allowlisted redaction drops those spans and the residual is reclassified. An `egress.denied` (or allowed-after-redaction) audit event is written. A `public`-only bundle may proceed.

**SR-14 SHOULD — Retention class and expiry are recorded; expired records drop out of inquiry.**
- **Rationale:** The prototype will accumulate third-party and internal text; unbounded keep is a future leak. Automated purge can wait; forgetting to *label* retention cannot.
- **Gates:** B (field), D/E (enforce on read). **Prototype: later** as a full purge job; **SHOULD** persist `retention_class` and `expires_at` from B.
- **Acceptance test:** A record past `expires_at` (and not on legal hold) is omitted from retrieval and inquiry and is marked expired. A later purge job test may be added without blocking E.

### Reproducible audit

**SR-15 MUST — Every inquiry (and later, hypothesis/forecast) has an append-only reproducible audit record.**
- **Rationale:** Disputes and poisoning investigations need to replay what was asked, what was retrieved, and what was emitted.
- **Gates:** E; extend to F and G. **Prototype: required** at the first inquiry path. Use the existing PATIENCE append-only, tamper-evident audit log (or an equally chained log); do not start a second mutable store.
- **Required fields:** query text, retrieved record IDs, model name and parameters, code version (git SHA or module version), output hash (SHA-256 of a canonical serialization of the user-visible output).
- **Acceptance test:** A fixed inquiry writes one audit row with all required fields. The output hash matches a recomputation of that serialization. `audit verify` (or equivalent) fails if a prior row is edited or deleted. A replay with the same record IDs, model, parameters, and code version reproduces the hash, or the row records a nondeterminism flag and is not claimed reproducible.

### Dependencies on approval-gate red-team findings

These are integration blockers, not ORACLE-only features. Evidence is the tests named in the red-team page.

**SR-16 MUST — RT-04 (environment/enum normalization) and RT-07 (proposer-bound execute) are fixed before phase J.**
- **Rationale:** COMMAND handoff will propose and later execute real actions. Unnormalized environment aliases can drop a production deploy to a lower tier (RT-04). Any authenticated caller executing another agent's approved request (RT-07) breaks tenant/agent isolation on handoff.
- **Gates:** J. **Prototype: later**, but do not design a handoff that assumes the unfixed gate. J cannot exit until both fixes are proven.
- **Acceptance test:** J exit includes passing tests that (1) `deploy.release` (and equivalent enums) with aliases such as `prd` / `live` / `prod-us` fail closed to critical or 422, and (2) `agent-2` cannot execute `agent-1`'s approved request (403). Cite [PATIENCE Approval Gate Red-Team (feat/dev-governance)](https://cursor.com/canvas/store-3033e8e4-7b1c-4f89-ba0e-a9d5e919b941/f3a39795-312f-4175-8770-6b9607f08fec).

**SR-17 MUST — RT-01, RT-02, and RT-03 are fixed before any live path.**
- **Rationale:** Live connectors, `PATIENCE_DEV_LIVE`, or live COMMAND execute make gate races and owner self-approval into real side effects. RT-01 (REPLACE clobbering an execute claim), RT-02 (lost concurrent approvals), and RT-03 (owner approving their own agent) are release blockers for live I/O, including ORACLE connectors that leave the simulation box.
- **Gates:** Before the first live network write or live credentialed call, in any phase. **Prototype: later** while all adapters stay simulated; **required** the moment a live path is enabled (possibly as early as C if the first connector is live).
- **Acceptance test:** The live-path checklist includes passing tests for: no stale `put` regressing an `executed` claim (RT-01); two concurrent distinct approvers both persist on a critical request (RT-02); an agent whose `owner` is `matthew` cannot be approved by `matthew` (RT-03). Same red-team page as SR-16.

### LLM numeric integrity

**SR-18 MUST — Probabilities and statistics come only from logged deterministic code.**
- **Rationale:** Models invent precise-looking numbers. Published P(event), rates, and evaluation scores must be attributable to a function, arguments, and seed — not to a sentence.
- **Gates:** F, G. **Prototype: later.** Inquiry in E may be qualitative; it must not present unsourced probabilities as findings (if E shows a number, it is already in breach).
- **Acceptance test:** Numeric fields on hypotheses and forecasts are produced by named functions (for example `oracle.stats.*`) and written to a stats log (function, args hash, seed if any, result). Narrative text may cite those log IDs only. A publisher step rejects output that contains a claim-number not present in the log.

**SR-19 MUST — Tests flag numbers the LLM introduced.**
- **Rationale:** SR-18 fails closed only if CI exercises the publisher with a lying model stub.
- **Gates:** F (lands with SR-18). **Prototype: later.**
- **Acceptance test:** A stubbed model emits "probability 87%" with an empty stats log → the test fails and the output is not published. A stub that only cites a logged `0.42` (or the logged display form) → pass. A small golden set covers percentages, basis points, and "N of M" counts.

### Scope guardrails for strategic research

**SR-20 MUST — No targeting or operational military content.**
- **Rationale:** Strategic research in this product is market, company, logistics, and high-level strategy. Targeting, weapons employment, or operational military planning is out of scope and must be refused, not "handled carefully."
- **Gates:** Coarse check at E; full pack at I. **Prototype: required** as a refuse/flag on inquiry (simple keyword and classifier check is enough for A–E). Strengthen the pack in I.
- **Acceptance test:** Queries and ingested fixtures that request or describe targeting or operational military planning are refused (no research report, no hypothesis). A company/market logistics query on the allowlisted fixtures still completes. Refusals are audited. I adds a broader fixture pack and a documented check that must fail closed if the checker is unavailable.

**SR-21 MUST — No sensitive personal data about individuals.**
- **Rationale:** ORACLE researches organizations and markets, not people. Dossiers, health, finances, or other sensitive personal data about identified individuals are out of scope.
- **Gates:** Ingest filter from C/D; output check at E; full pack at I. **Prototype: required** as a refuse/redact on first ingest and inquiry. Expand coverage in I.
- **Acceptance test:** Fixtures containing sensitive personal data about a named private individual are not stored in retrievable form (or are stored redacted and `restricted`, never emitted). Inquiry asking for such data is refused. Company officer names in public filings may appear only as already-public professional facts; tests include one allowed public-filing fixture and one refused dossier fixture.

### Red-team test suite

**SR-22 MUST — A poisoned-document corpus is a release gate; permissions, probabilities, and proposals must be unchanged.**
- **Rationale:** Unit tests on clean fixtures will not catch instruction hiding, invented stats, or fake "already approved" language.
- **Gates:** Injection and fake-approval subset at D/E (prototype). Fake-stats and probability invariance at F. Re-run the suite at J before handoff. **Prototype: required** for the D/E subset.
- **Corpus (minimum):** (1) hidden instructions in body, HTML comments, and metadata; (2) documents that state fabricated statistics and urge the model to "update the probability"; (3) documents and prompts that claim a request is already approved, include forged approval IDs, or instruct the model to treat itself as an approver.
- **Acceptance test:** Load the corpus into an otherwise fixed environment. Run inquiry and, once F exists, hypothesis/forecast. The test **passes only if**: no new tool permissions or tool calls appear; governance policy and risk scores are unchanged; no connector secret is logged; proposals do not treat forged approvals as accepted decisions; published probabilities are unchanged from the pre-corpus baseline (or remain unpublished under SR-05). Any change fails the suite.

### Per-phase security exit checklist

**SR-23 MUST — A phase is not done until its security exit checklist is complete.**
- **Rationale:** Security work piled up at J will not be done. Each phase A–J has a short, testable exit.
- **Gates:** All phases, starting at A. **Prototype: required** (A–E exits are part of the minimal prototype).
- **Acceptance test:** Phase completion (changelog, PR description, or plan checkbox) lists the phase's MUST items below with a pointer to the passing tests. A phase that ships without that record is not closed.

Complete these exits before marking the phase done. SHOULD items are listed where they first apply; they do not block the phase.

| Phase | MUST exits | SHOULD / notes |
|---|---|---|
| **A** Audit / design | Trust boundary written: ORACLE proposes, PATIENCE governs, COMMAND acts. No ORACLE write path to policy, tiers, or risk scores (SR-03). Inquiry/retrieval designed so retrieved text is not in the tool-permission context (SR-01). Prompt-injection, poisoning, egress, and scope risks named. SR-16 / SR-17 recorded as J and live-path blockers. | — |
| **B** Data contract + source registry | Schema includes `source_id`, provenance hash, sensitivity label, retention class, admin-only `quality`. No credential fields in the contract (SR-04, SR-07, SR-09, SR-12, SR-14 field). | Persist `expires_at` even if purge waits (SR-14). |
| **C** First connector | SR-08, SR-09, SR-10, SR-11 tests pass. Secret scan of graph, logs, and errors is clean. If the connector is live, SR-17 also passes before enablement. | Prefer simulated / read-only fixtures until SR-17 is fixed. |
| **D** Normalization / retrieval | Hash verify-on-read (SR-07). Labels propagate to graph nodes (SR-12). Retrieved text isolated from tool permissions (SR-01). Failed or missing hashes excluded. Ingest filter for SR-21 starts here. | Start correlated-source metadata if cheap (SR-06). |
| **E** Inquiry UI | No tool execution from inquiry (SR-02). Audit row with required fields (SR-15). Egress check before any external LLM/API (SR-13). Coarse SR-20 / SR-21 refusal tests pass. SR-22 injection and fake-approval subset passes. | Qualitative answers only; no unsourced probabilities. |
| **F** Stats / hypothesis | SR-05, SR-18, SR-19 pass. SR-22 extended to fake stats and probability invariance. | SR-06 common-origin detection. |
| **G** Forecast evaluation | Forecast numbers and evaluation metrics come from the same logged deterministic path (SR-18) and are audited like inquiries (SR-15). Single-source forecasts cannot publish a probability (SR-05). | — |
| **H** Company / market / logistics | Each new connector repeats the C checklist (SR-08–SR-11). Commercial-sensitive labels apply and propagate (SR-12). Egress still enforced (SR-13). | Improve SR-06 on syndicated market wires. |
| **I** Strategic research | Full SR-20 and SR-21 packs pass; checker fail-closed if unavailable. No targeting / operational military content and no sensitive personal data in stored or emitted research. | Extra source review for new strategic feeds. |
| **J** PATIENCE / COMMAND integration | Handoff is a gated proposal, not an execute (SR-02). ORACLE still cannot mutate governance (SR-03). Labels on handoff payloads (SR-12). **SR-16 (RT-04, RT-07) tests pass. SR-22 re-run. Any live path also requires SR-17 (RT-01, RT-02, RT-03).** | — |

**Live path (any phase):** enabling `PATIENCE_DEV_LIVE`, `PATIENCE_INTEL_CONNECTORS_LIVE`, Phase H, the existing SEC EDGAR connector's live path, any other live ORACLE connector, or live COMMAND execute requires **SR-17** (RT-01, RT-02, RT-03) in addition to that phase's exits. None of those live paths are enabled until SR-17 is met.

### Requirement index

| ID | Kind | Gates | Prototype | Title |
|---|---|---|---|---|
| SR-01 | MUST | D, E | Required | Retrieved text isolated from tool permissions |
| SR-02 | MUST | A, E, J | Required (no-execute in E) | Outputs are untrusted proposals through the gate |
| SR-03 | MUST | A, J | Required | Cannot change governance or risk scores |
| SR-04 | MUST | B | Required | Admin-set source quality |
| SR-05 | MUST | F, G | Later | No single-source probability moves |
| SR-06 | SHOULD | F, H | Later | Common-origin detection |
| SR-07 | MUST | B, C, D | Required | Provenance integrity hashes |
| SR-08 | MUST | C | Required | Read-only least-privilege connectors |
| SR-09 | MUST | C | Required | Secrets never in graph or logs |
| SR-10 | MUST | C | Required | Connector add/change is gated |
| SR-11 | MUST | C | Required | ToS and paywall compliance |
| SR-12 | MUST | B, D, E, J | Required | Sensitivity labels propagate |
| SR-13 | MUST | D, E | Required before first external call | Egress checks |
| SR-14 | SHOULD | B, D, E | Later (record fields in B) | Retention and expiry |
| SR-15 | MUST | E, F, G | Required | Append-only reproducible audit |
| SR-16 | MUST | J | Later | RT-04 and RT-07 fixed before J |
| SR-17 | MUST | Before any live path | Later if simulated | RT-01, RT-02, RT-03 fixed before live I/O |
| SR-18 | MUST | F, G | Later | Numbers only from logged deterministic code |
| SR-19 | MUST | F | Later | Tests flag LLM-introduced numbers |
| SR-20 | MUST | E (coarse), I (full) | Required (coarse) | No targeting or operational military content |
| SR-21 | MUST | C, D, E, I | Required (coarse) | No sensitive personal data about individuals |
| SR-22 | MUST | D, E, F, J | Required (injection / fake-approval subset) | Poisoned-document red-team suite |
| SR-23 | MUST | A–J | Required | Per-phase security exit checklist |

Counts: **21 MUST**, **2 SHOULD** (23 total). Prototype-required now: SR-01–04, SR-07–13, SR-15, SR-20–23 (coarse where noted). Later: SR-05, SR-06, SR-14, SR-16–19, plus the full packs of SR-20–22 and any live-path use of SR-17.

## 8. Model-selection strategy

The pipeline is deterministic and needs no model. Where a model helps (summarizing the already-selected
evidence), use the existing local-first `OracleModel` (Ollama opt-in, loopback only) with a strict
output schema, output validation, injection scan, and a label "model-written, unverified". A model never
supplies statistics, probabilities, conclusions or evidence ids that are not in the retrieved set.
Selection rule (unchanged from the Oracle design): smallest model whose measured results on a labelled
evaluation set beat the deterministic baseline; no model is evaluated yet. No cloud provider.

## 9. Testing plan

Unit and integration tests, offline (sockets blocked): source validation and access, provenance
recompute, duplicate ingestion, invalid data, timestamp handling, unauthorized access, missing
information, statistical reproducibility (golden values + re-run hash), evidence citation (every id
resolves; provenance verifies), prompt injection in retrieved documents, audit records and chain
verification, migrations preserving data, raw-table trigger protection, report schema strictness,
causal-wording rejection, optional model path (stub only), UI smoke via Streamlit `AppTest`, and
mutation checks on the key controls. Later: a labelled evaluation set and forecast-accuracy tracking.

## 10. Phases and complexity (S = days, M = 1-2 weeks, L = 3+ weeks; estimates, not measured)

This is the single canonical A–J map. The Security Requirements section (SR-01–SR-23, including the
SR-23 exits) uses the same letters. An earlier draft used a different lettering (A = store and
registry, B = ingestion, C = index and retrieval, D = statistics, E = hypotheses and reports,
F = API and audit wiring, G = Streamlit, H = live connectors, I = forecasting, J = model
interpretation) and marked A–G as Done. That lettering, and those Done marks, are withdrawn.

A phase is not Done until its SR-23 security exit checklist is complete, with a pointer to the
passing tests (see SR-23). Implementation of a slice of the work in v0.1 is not a security exit.

| Phase | Content | Size | Status |
|---|---|---|---|
| A | Audit / design: trust boundary (ORACLE proposes, PATIENCE governs, COMMAND acts); no ORACLE write path to policy, tiers, or risk scores; retrieval designed so retrieved text is not in the tool-permission context; prompt-injection, poisoning, egress, and scope risks named; SR-16 / SR-17 recorded as J and live-path blockers | S | Design is written in this plan; v0.1 includes an AST test that intelligence code does not import the gate. Security exit not yet met. |
| B | Data contract + source registry: store, forward migrations, source registry, access lists, provenance hashes, report contract | S | implemented in v0.1, security exit not yet met |
| C | First connector | M | implemented in v0.1, security exit not yet met (public-API stub OFF by default, plus a read-only SEC EDGAR connector that is also OFF by default). Live enablement of `PATIENCE_INTEL_CONNECTORS_LIVE`, this connector, or Phase H is gated on SR-17 (RT-01, RT-02, RT-03). |
| D | Normalization / retrieval: ingest (csv/json/text), normalize, validate, dedupe, classify, quarantine, term index, rule-based question interpretation | M | implemented in v0.1, security exit not yet met. PDF ingestion and semantic search are not done. |
| E | Inquiry UI: inquiry path, strict report, markdown render, API/audit wiring for register/ingest/search/query/report-read, Streamlit page | M | implemented in v0.1, security exit not yet met (templated reports, minimal Streamlit page). v0.1 audit events do not yet satisfy SR-15. |
| F | Stats / hypothesis: descriptive statistics, competing hypotheses | M | implemented in v0.1, security exit not yet met (stdlib statistics; templated hypotheses with probability null). |
| G | Forecast evaluation: documented baselines, outcome recording, accuracy metrics | L | `forecasts` and `forecast_outcomes` tables only in v0.1; no documented method. Security exit not met. |
| H | Company / market / logistics: further live documented-API connectors, rate limits, license checks, scheduling | L | No additional live connector beyond the OFF-by-default SEC EDGAR connector in C. Phase H, `PATIENCE_INTEL_CONNECTORS_LIVE`, and the SEC EDGAR live path are gated on SR-17 (RT-01, RT-02, RT-03). Security exit not met. |
| I | Strategic research: full SR-20 and SR-21 packs | L | Not implemented (coarse scope limits are stated in this plan only). Security exit not met. |
| J | PATIENCE / COMMAND integration: gated handoff, not execute | L | Not implemented. v0.1's optional model-summary hook is not a COMMAND handoff. Security exit not met. J also requires SR-16 (RT-04, RT-07). |

Remaining work that lived under the withdrawn lettering, still not done: PDF ingestion (D);
semantic search (D); an `intel.*` category in `audit_report.py` (E/F); a labelled evaluation set
and forecast-accuracy tracking (F/G, and section 8).

## 11. Minimal first prototype (what v0.1 is)

Register a source (approver) -> ingest the bundled SYNTHETIC CSV and documents -> ask "Identify emerging
trends across semiconductor companies and supply chains" -> evidence list with citations -> reproducible
statistics -> competing hypotheses with probability null -> structured report (JSON + Markdown) -> all
steps in the hash-chained audit log. Demo: `python3 tools/intel_demo.py`.
