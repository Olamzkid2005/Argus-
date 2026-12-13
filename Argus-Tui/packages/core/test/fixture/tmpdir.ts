import fs from "fs/promises"
import { tmpdir as osTmpdir } from "os"
import path from "path"

export const tmpdir = async () => {
  // Resolve the path macOS hands back: os.tmpdir() returns `/var/folders/...`,
  // but FSEvents reports the canonical `/private/var/folders/...`. Tests that
  // compare watcher event paths to files they created need the same spelling.
  const dir = await fs.realpath(await fs.mkdtemp(path.join(osTmpdir(), "opencode-core-test-")))
  return {
    path: dir,
    async [Symbol.asyncDispose]() {
      await fs.rm(dir, { recursive: true, force: true })
    },
  }
}
