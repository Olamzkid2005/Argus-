import { Effect } from "effect"
import type { DatabaseMigration } from "../migration"

export default {
  id: "20261211000000_durable_jobs",
  up(tx) {
    return Effect.gen(function* () {
      yield* tx.run(`
        CREATE TABLE \`durable_job\` (
          \`id\` text PRIMARY KEY NOT NULL,
          \`type\` text NOT NULL,
          \`title\` text,
          \`status\` text NOT NULL,
          \`parent_id\` text,
          \`session_id\` text,
          \`parent_session_id\` text,
          \`owner_pid\` integer NOT NULL,
          \`owner_token\` text NOT NULL,
          \`metadata\` text,
          \`output\` text,
          \`error\` text,
          \`recovery_attempts\` integer DEFAULT 0 NOT NULL,
          \`last_recovered_at\` integer,
          \`recovery_reason\` text,
          \`started_at\` integer,
          \`completed_at\` integer,
          \`time_created\` integer NOT NULL,
          \`time_updated\` integer NOT NULL
        );
      `)
      yield* tx.run(`CREATE INDEX \`idx_durable_job_status\` ON \`durable_job\` (\`status\`);`)
      yield* tx.run(`CREATE INDEX \`idx_durable_job_parent\` ON \`durable_job\` (\`parent_id\`);`)
      yield* tx.run(`CREATE INDEX \`idx_durable_job_session\` ON \`durable_job\` (\`session_id\`);`)
      yield* tx.run(`CREATE INDEX \`idx_durable_job_owner\` ON \`durable_job\` (\`owner_token\`);`)
      yield* tx.run(`
        CREATE TABLE \`durable_job_event\` (
          \`id\` text PRIMARY KEY NOT NULL,
          \`job_id\` text NOT NULL,
          \`kind\` text NOT NULL,
          \`detail\` text,
          \`metadata\` text,
          \`time_created\` integer NOT NULL,
          \`time_updated\` integer NOT NULL,
          CONSTRAINT \`fk_durable_job_event_job_id_durable_job_id_fk\` FOREIGN KEY (\`job_id\`) REFERENCES \`durable_job\`(\`id\`) ON DELETE CASCADE
        );
      `)
      yield* tx.run(`CREATE INDEX \`idx_durable_job_event_job\` ON \`durable_job_event\` (\`job_id\`, \`time_created\`);`)
    })
  },
} satisfies DatabaseMigration.Migration
