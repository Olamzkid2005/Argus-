# Assessment Lifecycle Benchmark

Repeatable local run showing the four stages of an assessment separately:

```bash
cd argus-workers
.venv/bin/python scripts/benchmark_assessment_lifecycle.py
```

The benchmark uses the real local SQLite finding/verification stores, the real
`VerificationEvidenceCollector`, the real `VerificationAgent` and the controlled
loopback SQL-injection fixture. It writes a machine-readable report to
`docs/benchmarks/assessment-lifecycle-benchmark.json`.

Latest run: detection PASS, reproduction PASS (CONFIRMED), evidence PASS
(5 referenced and captured artifact files), persistence PASS (reopened
repositories, report gate state `verified`).
