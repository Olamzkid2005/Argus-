"""SQLite DDL for the shared-state coordination runtime.

Local mode (``ARGUS_LOCAL_MODE=1``) keeps engagement state in one SQLite file
(``~/.argus/assessments/assessments.db`` by default). The coordination tables
live in that same file alongside ``engagements``/``findings`` so evidence
references can be validated against real records without a second store.

Every statement is idempotent (``IF NOT EXISTS``), matching the convention used
by ``database/sqlite_backend.py``. The PostgreSQL twin of this schema is
``database/migrations/065_shared_state_coordination.sql``.
"""

from __future__ import annotations

COORDINATION_TABLES: tuple[str, ...] = (
    "coord_announcements",
    "coord_announcement_acks",
    "coord_assignments",
    "coord_notes",
    "coord_tasks",
    "coord_task_dependencies",
    "coord_task_participants",
    "coord_landed",
    "coord_agents",
    "coord_events",
    "coord_cursors",
    "coord_assistance_requests",
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS coord_announcements (
    announcement_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    author_id TEXT NOT NULL,
    author_role TEXT NOT NULL DEFAULT 'agent',
    announcement_type TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    recipient_roles TEXT NOT NULL DEFAULT '[]',
    created_at REAL NOT NULL,
    expires_at REAL,
    superseded_by TEXT,
    requires_ack INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_coord_ann_engagement
    ON coord_announcements (engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_coord_ann_org
    ON coord_announcements (org_id, engagement_id);

CREATE TABLE IF NOT EXISTS coord_announcement_acks (
    announcement_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    acknowledged_at REAL NOT NULL,
    PRIMARY KEY (announcement_id, agent_id)
);

CREATE TABLE IF NOT EXISTS coord_assignments (
    assignment_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    role TEXT NOT NULL,
    objective_id TEXT,
    responsibility TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ASSIGNED',
    created_at REAL NOT NULL,
    assigned_by TEXT NOT NULL,
    expires_at REAL,
    released_at REAL,
    release_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_coord_asg_agent
    ON coord_assignments (engagement_id, agent_id, status);

CREATE TABLE IF NOT EXISTS coord_notes (
    note_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    author_agent_id TEXT NOT NULL,
    author_role TEXT NOT NULL DEFAULT 'agent',
    source_task_id TEXT,
    note_type TEXT NOT NULL,
    knowledge_type TEXT NOT NULL DEFAULT 'OTHER',
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    confidence REAL NOT NULL DEFAULT 0.5,
    relevance REAL NOT NULL DEFAULT 0.5,
    provenance TEXT NOT NULL DEFAULT '{}',
    validation_state TEXT NOT NULL DEFAULT 'unverified',
    superseded_by TEXT,
    duplicate_of TEXT,
    stale INTEGER NOT NULL DEFAULT 0,
    redacted INTEGER NOT NULL DEFAULT 0,
    graph_ref TEXT,
    target TEXT,
    dedupe_key TEXT,
    created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_coord_notes_engagement
    ON coord_notes (engagement_id, note_type, created_at);
CREATE INDEX IF NOT EXISTS idx_coord_notes_dedupe
    ON coord_notes (engagement_id, dedupe_key);
CREATE INDEX IF NOT EXISTS idx_coord_notes_author
    ON coord_notes (engagement_id, author_agent_id);

CREATE TABLE IF NOT EXISTS coord_tasks (
    task_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    parent_task_id TEXT,
    objective_id TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    task_type TEXT NOT NULL DEFAULT 'investigation',
    required_capabilities TEXT NOT NULL DEFAULT '[]',
    priority INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'READY',
    owner_agent_id TEXT,
    owner_role TEXT,
    collaborative INTEGER NOT NULL DEFAULT 0,
    created_by_agent_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    started_at REAL,
    completed_at REAL,
    lease_expires_at REAL,
    lease_heartbeat_at REAL,
    claim_token TEXT,
    fencing_version INTEGER NOT NULL DEFAULT 0,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 3,
    retry_policy TEXT NOT NULL DEFAULT '{}',
    completion_conditions TEXT NOT NULL DEFAULT '[]',
    required_deliverables TEXT NOT NULL DEFAULT '[]',
    required_evidence INTEGER NOT NULL DEFAULT 0,
    contract_version TEXT NOT NULL DEFAULT 'legacy.v0',
    result_schema TEXT NOT NULL DEFAULT 'legacy.v0',
    work_kind TEXT NOT NULL DEFAULT 'generic',
    required_outcomes TEXT NOT NULL DEFAULT '[]',
    failure_reason TEXT,
    cancellation_reason TEXT,
    blocked_reason TEXT,
    wait_reason TEXT,
    dedupe_key TEXT,
    depth INTEGER NOT NULL DEFAULT 0,
    superseded_by TEXT,
    origin_note_id TEXT,
    origin_event TEXT,
    targets TEXT NOT NULL DEFAULT '[]',
    progress TEXT NOT NULL DEFAULT '{}',
    last_progress_at REAL,
    question TEXT,
    assistance_request_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_coord_tasks_queue
    ON coord_tasks (engagement_id, status, priority);
CREATE INDEX IF NOT EXISTS idx_coord_tasks_owner
    ON coord_tasks (engagement_id, owner_agent_id);
CREATE INDEX IF NOT EXISTS idx_coord_tasks_parent
    ON coord_tasks (engagement_id, parent_task_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_coord_tasks_dedupe
    ON coord_tasks (engagement_id, dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS ux_coord_tasks_claim_token
    ON coord_tasks (claim_token) WHERE claim_token IS NOT NULL;

CREATE TABLE IF NOT EXISTS coord_task_dependencies (
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    depends_on_task_id TEXT NOT NULL,
    dependency_kind TEXT NOT NULL DEFAULT 'REQUIRED',
    PRIMARY KEY (task_id, depends_on_task_id)
);
CREATE INDEX IF NOT EXISTS idx_coord_deps_dependency
    ON coord_task_dependencies (engagement_id, depends_on_task_id);

CREATE TABLE IF NOT EXISTS coord_task_participants (
    task_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    claim_token TEXT,
    lease_expires_at REAL,
    lease_heartbeat_at REAL,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    joined_at REAL NOT NULL,
    PRIMARY KEY (task_id, agent_id)
);
CREATE INDEX IF NOT EXISTS idx_coord_participants_task
    ON coord_task_participants (task_id, status);
CREATE INDEX IF NOT EXISTS idx_coord_participants_engagement
    ON coord_task_participants (engagement_id, agent_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS ux_coord_participants_claim_token
    ON coord_task_participants (claim_token) WHERE claim_token IS NOT NULL;

CREATE TABLE IF NOT EXISTS coord_landed (
    submission_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    claim_token TEXT,
    attempt_number INTEGER NOT NULL DEFAULT 0,
    deliverable_summary TEXT NOT NULL DEFAULT '',
    structured_output TEXT NOT NULL DEFAULT '{}',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    graph_changes TEXT NOT NULL DEFAULT '[]',
    finding_ids TEXT NOT NULL DEFAULT '[]',
    verification_refs TEXT NOT NULL DEFAULT '[]',
    contract_version TEXT NOT NULL DEFAULT 'legacy.v0',
    result_schema TEXT NOT NULL DEFAULT 'legacy.v0',
    result_status TEXT NOT NULL DEFAULT '',
    result_validated INTEGER NOT NULL DEFAULT 0,
    validation_errors TEXT NOT NULL DEFAULT '[]',
    submitted_at REAL NOT NULL,
    acceptance_status TEXT NOT NULL DEFAULT 'PENDING',
    reviewer_id TEXT,
    rejection_reason TEXT,
    reviewed_at REAL,
    acceptance_checks TEXT NOT NULL DEFAULT '{}',
    submission_key TEXT
);
CREATE INDEX IF NOT EXISTS idx_coord_landed_task
    ON coord_landed (task_id, submitted_at);
CREATE UNIQUE INDEX IF NOT EXISTS ux_coord_landed_key
    ON coord_landed (engagement_id, submission_key) WHERE submission_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS coord_agents (
    engagement_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    role TEXT NOT NULL,
    capabilities TEXT NOT NULL DEFAULT '[]',
    lifecycle_state TEXT NOT NULL DEFAULT 'CREATED',
    current_task_id TEXT,
    registered_at REAL NOT NULL,
    last_heartbeat_at REAL,
    last_progress_at REAL,
    last_evidence_at REAL,
    failure_count INTEGER NOT NULL DEFAULT 0,
    retry_count INTEGER NOT NULL DEFAULT 0,
    resource_usage TEXT NOT NULL DEFAULT '{}',
    cancellation_state TEXT NOT NULL DEFAULT '',
    is_commander INTEGER NOT NULL DEFAULT 0,
    terminated_at REAL,
    session_id TEXT,
    last_progress_note TEXT,
    heartbeat_sequence INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (engagement_id, agent_id)
);
CREATE INDEX IF NOT EXISTS idx_coord_agents_state
    ON coord_agents (engagement_id, lifecycle_state);

CREATE TABLE IF NOT EXISTS coord_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    idempotency_key TEXT
);
CREATE INDEX IF NOT EXISTS idx_coord_events_engagement
    ON coord_events (engagement_id, event_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_coord_events_idem
    ON coord_events (engagement_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS coord_cursors (
    engagement_id TEXT NOT NULL,
    consumer TEXT NOT NULL,
    last_event_id INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL,
    PRIMARY KEY (engagement_id, consumer)
);

CREATE TABLE IF NOT EXISTS coord_assistance_requests (
    request_id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    requesting_agent_id TEXT NOT NULL,
    required_capability TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    evidence_refs TEXT NOT NULL DEFAULT '[]',
    expected_deliverable TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'OPEN',
    created_at REAL NOT NULL,
    claimed_by TEXT,
    claimed_at REAL,
    resolved_at REAL,
    follow_up_task_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_coord_assist_open
    ON coord_assistance_requests (engagement_id, status, required_capability);
"""


__all__ = ["COORDINATION_TABLES", "SCHEMA_SQL"]
