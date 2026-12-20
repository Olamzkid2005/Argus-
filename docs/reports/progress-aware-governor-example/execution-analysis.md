# Execution analysis — ENG-ACCEPTANCE

- Phase: `scan`
- Source: `continuity_journal` (durable journal; events survive a restart)
- Duration: 1105.0 seconds
- Events recorded: 85
- Agents: 5
- Tool executions: 7
- Findings accepted: 2
- Verified discoveries: 0
- Verified discoveries per minute: 0.0
- Time to first discovery (seconds): 270.0
- Time to first verified finding (seconds): None
- Objective completion rate: 0.4

## Tool utilization

- Registered tools: 40
- Operationally available: 4
- Eligible for this objective: 3
- Selected: httpx, nuclei, jwt_tool
- Actually executed: httpx, nuclei, jwt_tool
- Failed: httpx
- Eligible-tool utilization: 1.0
- Relevant tools skipped:
  - `nmap`: capability_not_relevant:port_scanning

## Agent productivity

| Agent | State | Actions | Tools | Failed | Findings | Meaningful progress | Stalled | Replanned |
|---|---|---:|---:|---:|---:|---:|---|---|
| `blocked-agent` | BLOCKED | 1 | 1 | 1 | 0 | 0 | no | no |
| `clean-agent` | COMPLETED | 2 | 2 | 0 | 0 | 2 | no | no |
| `jwt-analyst` | COMPLETED | 1 | 1 | 0 | 1 | 2 | no | no |
| `stalled-prober` | STALLED | 3 | 3 | 0 | 1 | 2 | yes | yes |
| `untested-agent` | COMPLETED | 0 | 0 | 0 | 0 | 0 | no | no |

## Repeated actions

- Repeated executions: 2
- Duplicate execution rate: 0.2857
  - `8edb4d88e77547b2202fc948` repeated 3 time(s)

## Stagnation and replanning

- Stagnation reviews: 1
- Stagnation interventions: 1
- Stalled agents: stalled-prober
- Replans generated: 1
- Replans rejected (not materially different): 0
- Replan recovery rate: 1.0

## Errors and limits

- tool_execution_failed (blocked-agent, httpx): Blocked by middleware: out of scope: out of scope: https://outside.test/admin
- agent_failed (blocked-agent, n/a): no tool execution succeeded; the agent has no evidence

## Unresolved objectives

- stalled-prober: Probe the login endpoint for exposed behavior (incomplete)

## Evidence and usage

- Tool executions with a real execution id: 7/7- Unattributed execution ids: 0
- Findings: 2 | Verified: 0
- Token usage: 0
