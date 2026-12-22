-- Migration 065: shared-state agent coordination runtime (five domains).
--
-- ADDITIVE AND IDEMPOTENT. The migration runner owns the transaction; do not
-- add explicit BEGIN/COMMIT here.
--
-- This is the PostgreSQL twin of coordination/schema_sqlite.py. It is the
-- authoritative coordination substrate for the announce / assign / notes /
-- subtasks / landed domains, plus the supporting agent registry, durable event
-- cursor and assistance-request tables. It never duplicates the exploration
-- graph (graph_nodes/planner_todos), findings/verification_results, SPEC or
-- incremental intelligence: those remain authoritative and are referenced here
-- only by id/evidence-ref.
--
-- Identifiers are TEXT (not UUID) because local-mode engagement ids are text
-- (`ENG-...`), org ids may be either a UUID or a local tenant key, and the
-- coordination code path is identical on SQLite and PostgreSQL. JSON payloads
-- are stored as redacted JSON text; only status/priority/dedupe columns are
-- queried structurally.
--
-- Rollback: DROP TABLE IF EXISTS coord_assistance_requests, coord_cursors,
-- coord_events, coord_agents, coord_landed, coord_task_participants,
-- coord_task_dependencies, coord_tasks, coord_notes, coord_assignments,
-- coord_announcement_acks, coord_announcements CASCADE;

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
    created_at DOUBLE PRECISION NOT NULL,
    expires_at DOUBLE PRECISION,
    superseded_by TEXT,
    requires_ack INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_coord_ann_engagement
    ON coord_announcements (engagement_id, created_at);
CREATE INDEX IF NOT EXISTS idx_coord_ann_org
    ON coord_announcements (org_id, engagement_id);
COMMENT ON TABLE coord_announcements IS
    'Shared directives and investigation-wide updates (announce domain).';

CREATE TABLE IF NOT EXISTS coord_announcement_acks (
    announcement_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    acknowledged_at DOUBLE PRECISION NOT NULL,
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
    created_at DOUBLE PRECISION NOT NULL,
    assigned_by TEXT NOT NULL,
    expires_at DOUBLE PRECISION,
    released_at DOUBLE PRECISION,
    release_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_coord_asg_agent
    ON coord_assignments (engagement_id, agent_id, status);
COMMENT ON TABLE coord_assignments IS
    'Agent responsibilities and role allocation (assign domain).';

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
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    relevance DOUBLE PRECISION NOT NULL DEFAULT 0.5,
    provenance TEXT NOT NULL DEFAULT '{}',
    validation_state TEXT NOT NULL DEFAULT 'unverified',
    superseded_by TEXT,
    duplicate_of TEXT,
    stale INTEGER NOT NULL DEFAULT 0,
    redacted INTEGER NOT NULL DEFAULT 0,
    graph_ref TEXT,
    target TEXT,
    dedupe_key TEXT,
    created_at DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_coord_notes_engagement
    ON coord_notes (engagement_id, note_type, created_at);
CREATE INDEX IF NOT EXISTS idx_coord_notes_dedupe
    ON coord_notes (engagement_id, dedupe_key);
CREATE INDEX IF NOT EXISTS idx_coord_notes_author
    ON coord_notes (engagement_id, author_agent_id);
COMMENT ON TABLE coord_notes IS
    'Shared investigation knowledge with provenance and evidence references (notes domain).';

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
    created_at DOUBLE PRECISION NOT NULL,
    started_at DOUBLE PRECISION,
    completed_at DOUBLE PRECISION,
    lease_expires_at DOUBLE PRECISION,
    lease_heartbeat_at DOUBLE PRECISION,
    claim_token TEXT,
    fencing_version INTEGER NOT NULL DEFAULT 0,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    max_retries INTEGER NOT NULL DEFAULT 3,
    retry_policy TEXT NOT NULL DEFAULT '{}',
    completion_conditions TEXT NOT NULL DEFAULT '[]',
    required_deliverables TEXT NOT NULL DEFAULT '[]',
    required_evidence INTEGER NOT NULL DEFAULT 0,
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
    last_progress_at DOUBLE PRECISION,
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
COMMENT ON TABLE coord_tasks IS
    'Dynamic investigation work queue with lease/fencing and DAG dependencies (subtasks domain).';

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
    lease_expires_at DOUBLE PRECISION,
    lease_heartbeat_at DOUBLE PRECISION,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    joined_at DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (task_id, agent_id)
);
CREATE INDEX IF NOT EXISTS idx_coord_participants_task
    ON coord_task_participants (task_id, status);
CREATE INDEX IF NOT EXISTS idx_coord_participants_engagement
    ON coord_task_participants (engagement_id, agent_id, status);
CREATE UNIQUE INDEX IF NOT EXISTS ux_coord_participants_claim_token
    ON coord_task_participants (claim_token) WHERE claim_token IS NOT NULL;
COMMENT ON TABLE coord_task_participants IS
    'Explicit collaborators on collaborative subtasks: own fenced claim token and lease per agent.';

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
    submitted_at DOUBLE PRECISION NOT NULL,
    acceptance_status TEXT NOT NULL DEFAULT 'PENDING',
    reviewer_id TEXT,
    rejection_reason TEXT,
    reviewed_at DOUBLE PRECISION,
    acceptance_checks TEXT NOT NULL DEFAULT '{}',
    submission_key TEXT
);
CREATE INDEX IF NOT EXISTS idx_coord_landed_task
    ON coord_landed (task_id, submitted_at);
CREATE UNIQUE INDEX IF NOT EXISTS ux_coord_landed_key
    ON coord_landed (engagement_id, submission_key) WHERE submission_key IS NOT NULL;
COMMENT ON TABLE coord_landed IS
    'Submitted deliverables and acceptance results (landed domain); never grants verified finding status.';

CREATE TABLE IF NOT EXISTS coord_agents (
    engagement_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    org_id TEXT NOT NULL,
    role TEXT NOT NULL,
    capabilities TEXT NOT NULL DEFAULT '[]',
    lifecycle_state TEXT NOT NULL DEFAULT 'CREATED',
    current_task_id TEXT,
    registered_at DOUBLE PRECISION NOT NULL,
    last_heartbeat_at DOUBLE PRECISION,
    last_progress_at DOUBLE PRECISION,
    last_evidence_at DOUBLE PRECISION,
    failure_count INTEGER NOT NULL DEFAULT 0,
    retry_count INTEGER NOT NULL DEFAULT 0,
    resource_usage TEXT NOT NULL DEFAULT '{}',
    cancellation_state TEXT NOT NULL DEFAULT '',
    is_commander INTEGER NOT NULL DEFAULT 0,
    terminated_at DOUBLE PRECISION,
    session_id TEXT,
    last_progress_note TEXT,
    heartbeat_sequence INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (engagement_id, agent_id)
);
CREATE INDEX IF NOT EXISTS idx_coord_agents_state
    ON coord_agents (engagement_id, lifecycle_state);
COMMENT ON TABLE coord_agents IS
    'Coordination agent registry: lifecycle, heartbeat and meaningful-progress state.';

CREATE TABLE IF NOT EXISTS coord_events (
    event_id BIGSERIAL PRIMARY KEY,
    org_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    task_id TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT '{}',
    created_at DOUBLE PRECISION NOT NULL,
    idempotency_key TEXT
);
CREATE INDEX IF NOT EXISTS idx_coord_events_engagement
    ON coord_events (engagement_id, event_id);
CREATE UNIQUE INDEX IF NOT EXISTS ux_coord_events_idem
    ON coord_events (engagement_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
COMMENT ON TABLE coord_events IS
    'Durable coordination event log; (engagement_id, event_id) is the change cursor.';

CREATE TABLE IF NOT EXISTS coord_cursors (
    engagement_id TEXT NOT NULL,
    consumer TEXT NOT NULL,
    last_event_id BIGINT NOT NULL DEFAULT 0,
    updated_at DOUBLE PRECISION NOT NULL,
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
    created_at DOUBLE PRECISION NOT NULL,
    claimed_by TEXT,
    claimed_at DOUBLE PRECISION,
    resolved_at DOUBLE PRECISION,
    follow_up_task_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_coord_assist_open
    ON coord_assistance_requests (engagement_id, status, required_capability);
COMMENT ON TABLE coord_assistance_requests IS
    'Shared-state assistance requests; a specialist discovers and claims the follow-up task.';
