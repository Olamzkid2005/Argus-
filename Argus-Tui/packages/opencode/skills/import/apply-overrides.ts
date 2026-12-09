#!/usr/bin/env bun
/**
 * Re-derive skill metadata and apply Argus-owned corrections.
 *
 * Usage:
 *   bun run skills/import/apply-overrides.ts
 *
 * Safe to run repeatedly: upstream documents and hashes are never modified.
 */

import { dirname, join, resolve } from "path"
import { fileURLToPath } from "url"

import { applyArgusLibraryOverrides } from "./lib/argus-overrides"

const PACKAGE_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../..")
const libraryRoot = join(PACKAGE_ROOT, "skills", "library")
const overlaysRoot = join(PACKAGE_ROOT, "skills", "overlays")

try {
  const result = applyArgusLibraryOverrides(libraryRoot, overlaysRoot)
  process.stdout.write(
    `Regenerated metadata for ${result.updated} skills; applied ${result.applied} Argus correction(s).\n`,
  )
} catch (error) {
  process.stderr.write(`Apply overrides failed: ${(error as Error).message}\n`)
  process.exitCode = 1
}
