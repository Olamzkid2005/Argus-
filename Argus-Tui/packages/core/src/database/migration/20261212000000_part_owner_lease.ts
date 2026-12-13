import { Effect } from "effect"
import type { DatabaseMigration } from "../migration"

export default {
  id: "20261212000000_part_owner_lease",
  up(tx) {
    return Effect.gen(function* () {
      // Which process owns an in-flight tool part (BUG-005). Recovery used to
      // assume every `running` row older than startup was abandoned, which
      // marked another live Argus instance's task interrupted when two shared
      // this database. The owner is a per-process token plus pid and start
      // fingerprint: a pid alone is not an identity, because the OS reuses it.
      // Nullable for rows written before this migration and for non-tool parts;
      // a null owner on an in-flight tool part is treated as orphaned.
      yield* tx.run(`ALTER TABLE \`part\` ADD COLUMN \`owner_token\` text;`)
      yield* tx.run(`ALTER TABLE \`part\` ADD COLUMN \`owner_pid\` integer;`)
      yield* tx.run(`ALTER TABLE \`part\` ADD COLUMN \`owner_start\` text;`)
    })
  },
} satisfies DatabaseMigration.Migration
