#!/usr/bin/env node
/**
 * Portable host-directory snapshotter for validate-isolation.sh (Task 002).
 *
 * validate-isolation.sh must prove that running the documented build commands
 * writes NOTHING outside the repository-local cache (`.local/**`). It snapshots
 * the real host-global tool/cache directories before and after a hostile-PATH
 * build and asserts they are byte/mtime identical.
 *
 * RUNTIME CONTRACT (this is the whole point of the portability repair):
 *   * This helper is a Node.js ESM module executed ONLY by the repository-
 *     pinned Node under `.local/toolchains/node/**`, resolved via
 *     `scripts/jsenv.sh` (which exports CTV_NODE as an ABSOLUTE path to the
 *     pinned node). It is never invoked through an ambient `python3` or an
 *     ambient `node` found on PATH. Callers resolve the pinned node themselves
 *     and pass it explicitly; see validate-isolation.sh / test-isolation-
 *     portable.sh.
 *   * It uses ONLY the Node standard library (node:crypto, node:fs, node:path),
 *     so it runs identically on Linux x86_64 and Darwin arm64 with no host-
 *     global install and no package fetch.
 *
 * It is the portable replacement for the GNU-only pipeline that used to live in
 * the shell script::
 *
 *     find "$DIR" -type f -printf '%p %s %T@\n' 2>/dev/null | sort | md5sum
 *
 * `find -printf` is a GNU extension (BSD find on stock macOS arm64 rejects it)
 * and `md5sum` is not present on stock macOS (which ships `md5` instead). This
 * module reimplements the same snapshot with the Node standard library,
 * preserving the original fidelity: every regular (non-symlink) file is
 * recorded with its size and nanosecond modification time, the records are
 * sorted, and a digest of the concatenation is emitted. Any size or mtime
 * change -- the exact mutations the old GNU pipeline detected -- changes the
 * digest.
 *
 * It also records the maximum mtime of a directory (the `--max-mtime DIR` mode)
 * for the human-readable failure diagnostic, replacing the GNU-only
 * `find "$DIR" -type f -printf '%T@\n' | sort -n | tail -1`.
 *
 * Usage (invoke with the pinned node):
 *     node host-snapshot.mjs [--maxdepth N DIR | DIR]...
 *         Walk each DIR (skipping it if absent) and print one SHA-256 hex digest
 *         of the sorted (path, size, mtime-ns) records for its regular files.
 *         `--maxdepth N DIR` restricts the walk to N directory levels below DIR.
 *
 *     node host-snapshot.mjs --max-mtime DIR
 *         Print the largest mtime (epoch nanoseconds) among regular files under
 *         DIR, or "0" when DIR is absent/empty.
 *
 * Exit status: 0 on success; 2 on a usage error. Deterministic and side-effect
 * free (read-only); never writes to any of the walked directories.
 *
 * Fidelity notes:
 *   * Symlinks are never traversed and are never counted as regular files
 *     (this mirrors `find DIR -type f` without `-L`, which is what the old GNU
 *     pipeline used). A symlink therefore cannot mask a real file write.
 *   * Depth semantics match `find ROOT -maxdepth N -type f`: the start dir is
 *     depth 0, so files at depth 1..N are included and files at depth > N are
 *     not.
 *   * Filenames are handled as opaque path strings (spaces, newlines, unicode,
 *     leading dots, etc.); records are sorted by the full normalized path so
 *     the digest is independent of directory traversal order.
 */

import { createHash } from 'node:crypto';
import { lstat, readdir } from 'node:fs/promises';
import { join, normalize, sep } from 'node:path';

/**
 * Number of path segments in an absolute path (root "/" is 0). Used for the
 * relative-depth computation shared by every walked directory.
 */
function segments(p) {
  const n = normalize(p);
  if (n === sep) return 0;
  return n.split(sep).filter((s) => s.length > 0).length;
}

/**
 * Yield [path, size, mtimeNs] for every regular non-symlink file under root,
 * honoring an optional depth limit (maxdepth N == include files at relative
 * depth 1..N, exclude deeper). Mirrors `find root -type f` and
 * `find root -maxdepth N -type f` (GNU and BSD agree: without -L, symlinks are
 * never traversed or counted as regular files).
 *
 * Deterministic: directory entries are sorted before descent/emission, so the
 * walk order is stable regardless of readdir order (the snapshot() stage sorts
 * again by full path anyway).
 */
async function* entries(root, maxdepth) {
  const base = segments(root);
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let names;
    try {
      names = await readdir(dir, { withFileTypes: true });
    } catch {
      continue; // unreadable/missing subdirs are skipped, never fatal
    }
    names.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    const relDepth = segments(dir) - base; // 0 == root itself
    for (const ent of names) {
      const p = join(dir, ent.name);
      if (ent.isDirectory()) {
        // Descend only while a child directory could still hold in-scope files
        // (relative depth of this dir is relDepth; its subdirs are relDepth+1).
        if (maxdepth === null || relDepth + 1 < maxdepth) {
          stack.push(p);
        }
      } else if (ent.isFile()) {
        // Dirent.isFile() is false for symlinks, so symlinks are never counted
        // and never traversed (matches find without -L). Re-stat with lstat to
        // be certain we only record true regular files and to get the exact
        // size + nanosecond mtime.
        let st;
        try {
          st = await lstat(p, { bigint: true });
        } catch {
          continue;
        }
        if (!st.isFile()) continue;
        yield [normalize(p), st.size, st.mtimeNs];
      }
    }
  }
}

/**
 * Return the SHA-256 hex digest of the sorted snapshot records for the given
 * (root, maxdepth) list. Absent/non-directory roots are skipped.
 */
async function snapshot(roots) {
  const records = [];
  for (const [root, maxdepth] of roots) {
    let st;
    try {
      st = await lstat(root);
    } catch {
      continue;
    }
    if (!st.isDirectory()) continue;
    for await (const rec of entries(root, maxdepth)) {
      records.push(rec);
    }
  }
  records.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const h = createHash('sha256');
  for (const [path, size, mtimeNs] of records) {
    h.update(`${path}\t${size}\t${mtimeNs}\n`);
  }
  return h.digest('hex');
}

/**
 * Return the largest mtime (epoch nanoseconds) among regular files under root,
 * or 0n when root is absent/empty.
 */
async function maxMtime(root) {
  let best = 0n;
  let st;
  try {
    st = await lstat(root);
  } catch {
    return best;
  }
  if (!st.isDirectory()) return best;
  for await (const [, , mtimeNs] of entries(root, null)) {
    if (mtimeNs > best) best = mtimeNs;
  }
  return best;
}

function usage(msg) {
  process.stderr.write(`${msg}\n`);
  return 2;
}

async function main(argv) {
  const args = argv.slice(2);

  if (args.length > 0 && args[0] === '--max-mtime') {
    if (args.length !== 2) {
      return usage('usage: host-snapshot.mjs --max-mtime DIR');
    }
    process.stdout.write(`${(await maxMtime(args[1])).toString()}\n`);
    return 0;
  }

  const roots = [];
  let i = 0;
  while (i < args.length) {
    if (args[i] === '--maxdepth') {
      if (i + 2 >= args.length) {
        return usage('usage: host-snapshot.mjs [--maxdepth N DIR | DIR]...');
      }
      const depth = Number(args[i + 1]);
      if (!Number.isInteger(depth) || depth < 1) {
        return usage(`error: --maxdepth expects a positive integer, got '${args[i + 1]}'`);
      }
      roots.push([args[i + 2], depth]);
      i += 3;
    } else {
      roots.push([args[i], null]);
      i += 1;
    }
  }

  process.stdout.write(`${await snapshot(roots)}\n`);
  return 0;
}

main(process.argv).then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    process.stderr.write(`error: ${err && err.stack ? err.stack : err}\n`);
    process.exitCode = 2;
  }
);
