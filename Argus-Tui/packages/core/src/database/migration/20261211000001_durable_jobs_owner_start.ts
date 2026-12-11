import { Effect } from "effect"
import type { DatabaseMigration } from "../migration"

export default {
  id: "20261211000001_durable_jobs_owner_start",
  up(tx) {
    return Effect.gen(function* () {
      // A pid alone is not an identity: the OS can reuse it after the owner
      // dies. This column stores the platform start fingerprint recorded when
      // ownership was claimed, so recovery can tell a reused pid from the
      // original process. Nullable for rows written before this migration.
      yield* tx.run(`ALTER TABLE \`durable_job\` ADD COLUMN \`owner_start\` text;`)
    })
  },
} satisfies DatabaseMigration.Migration
