# ADR 001: Private organization deployment with separate HTTP and scan workers

Status: accepted direction; worker/database changes scheduled for Phase 3.

## Context

ReconAI handles sensitive infrastructure evidence and initiates active scans.
Its current queue and cancellation flags live inside the web process. SQLite
and background threads support the local workbench but do not provide shared
worker ownership or customer isolation.

## Decision

Build a private deployment for one organization first. Integrate organizational
identity and explicit roles before exposing shared scan controls. Keep a modular
application with clear HTTP, application-service, persistence and scanner
boundaries. Run scanning in a separately supervised worker with durable job
claims; store shared deployment data in PostgreSQL using versioned migrations.
Retain SQLite as the local edition during a tested transition.

Model-generated interpretation remains separate from measured observations and
deterministic risk calculations. Public discovery results cannot expand target
authorization. Every scan requires an approved scope; authorization must be
checked again when a worker executes a queued job.

## Consequences

Existing evidence needs a migration and restore path. Jobs need ownership,
leases, retries, cancellation and idempotency semantics before multiple workers
can run. HTTP application initialization must stop launching worker threads
implicitly as part of the Phase 3/4 refactor. Until then, multiple WSGI processes
are unsupported. These decisions do not authorize public deployment now.

Multi-customer SaaS would require a separate isolation design and tests covering
every query, job, artifact, cache and audit event. A tenant identifier alone is
insufficient. No SaaS isolation is claimed by this roadmap.
