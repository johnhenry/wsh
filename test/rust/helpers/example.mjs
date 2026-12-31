// The programs in crates/wsh-core/examples that tests compare the JavaScript code with.
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');

/** The path of a built example. Without it the file fails: a skipped group is easily missed, and Node does not count its tests (#431). */
export function example(name) {
  const bin = process.env[`WSH_${name.toUpperCase()}_BIN`] || path.join(REPO_ROOT, 'target', 'debug', 'examples', name);
  if (!existsSync(bin)) throw new Error(`no ${bin}: run \`cargo build -p wsh-core --examples\` first (\`npm run test:rust\` does)`);
  return bin;
}
