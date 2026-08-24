#!/usr/bin/env python3
"""Pre-extraction archive safety check for the pinned WASM C toolchain.

Rejects, before any extraction:
  * every symlink entry,
  * every hardlink entry,
  * every unsafe lexical path (absolute, or containing a ".." component),
  * every unsafe link target (absolute, or containing a ".." component).

The official pinned Zig archive contains no links at all; any link entry means
the archive is not the pinned artifact (or is malicious) and must be rejected.

We read the raw tar typeflag via Python's tarfile so hardlinks are detected
reliably (bsdtar's `-t` listing hides the hardlink type, but the tar header
carries it and tarfile exposes it through TarInfo.islnk()).

Exit status: 0 when the archive is safe; 1 with a diagnostic otherwise.
"""
import sys
import tarfile

MAX_REPORT = 50


def unsafe_problems(archive_path):
    """Return a list of human-readable problems; empty means safe."""
    problems = []
    try:
        tf = tarfile.open(archive_path, "r:*")
    except Exception as exc:  # corrupt/undecodable archive fails closed
        return ["cannot read archive: %r" % (exc,)]

    with tf:
        for member in tf.getmembers():
            name = member.name
            is_link = member.issym() or member.islnk()
            parts = name.replace("\\", "/").split("/")
            bad_name = name.startswith("/") or ".." in parts

            bad_target = False
            if is_link:
                target_parts = member.linkname.replace("\\", "/").split("/")
                bad_target = member.linkname.startswith("/") or ".." in target_parts

            if is_link or bad_name or bad_target:
                kind = "symlink" if member.issym() else ("hardlink" if member.islnk() else "entry")
                arrow = (" -> %r" % member.linkname) if is_link else ""
                problems.append(
                    "unsafe %s %r (type=%r)%s" % (kind, name, member.type, arrow)
                )
    return problems


def main():
    if len(sys.argv) != 2:
        print("usage: check-archive.py <archive>", file=sys.stderr)
        return 2
    problems = unsafe_problems(sys.argv[1])
    if problems:
        print(
            "error: archive %r contains unsafe entries; refusing to extract:"
            % sys.argv[1],
            file=sys.stderr,
        )
        for problem in problems[:MAX_REPORT]:
            print("  " + problem, file=sys.stderr)
        if len(problems) > MAX_REPORT:
            print("  ... and %d more" % (len(problems) - MAX_REPORT), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
