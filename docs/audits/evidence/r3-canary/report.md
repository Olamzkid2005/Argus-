# R3 Gate A Canary Report

- Engagement: `eng-canary-414276d659ba`
- Finding: `f73de9f6-dafd-46f8-8d9b-ba6cdc66adfb`
- Status: CONFIRMED
- Verification contract: `sql-injection-differential-response`
- verification_results rows: 1

## Reproduction

GET /search?q=1 with an SQL injection payload returns an SQL error marker, while the benign control value returns a normal page.
