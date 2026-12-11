/**
 * Configuration file locations.
 *
 * The one place the Argus runtime asks where the user and project
 * configuration live, so the loader, the TargetValidator and the /config
 * overlay cannot disagree about which files hold the settings.
 */
import { StoragePaths } from "../storage/paths"
import { PROJECT_ROOT } from "../shared/path"
import { join } from "path"

let _userConfigPath: string | undefined
let _projectConfigPath: string | undefined

/** User configuration: ~/.argus/config.yaml (honours ARGUS_DATA_DIR). */
export function userConfigPath(): string {
  return _userConfigPath ?? StoragePaths.config
}

/** Project configuration: <project root>/argus.config.yaml. */
export function projectConfigPath(): string {
  return _projectConfigPath ?? join(PROJECT_ROOT, "argus.config.yaml")
}

/**
 * Test seam: point the runtime at different files. Production never calls it;
 * `undefined` restores the real StoragePaths / project config paths.
 */
export function setConfigPaths(paths: { user?: string; project?: string }): void {
  _userConfigPath = paths.user
  _projectConfigPath = paths.project
}
