# Repository assets

## Current inventory and measurement

`assets/demo.gif` is a generated demo recording tracked in normal Git history.
Its working-copy size in this session was **21,049,422 bytes (~21.0 MB / 20.1
MiB)**. `assets/banner.svg` is generated vector art and remains a small,
diffable text asset. Fixture binaries under `tests/fixtures` are intentionally
small analysis inputs and are not media assets.

## What `.gitattributes` changes

`.gitattributes` marks generated demo/media globs (`assets/*.gif`, PNG, JPEG,
WebP, MP4, MOV, WebM) `binary`. Git's `binary` alias is `-diff -merge -text`:

- `-diff`: don't render a textual diff for these blobs;
- `-merge`: don't attempt an automatic text merge;
- `-text`: don't run EOL conversion / text normalization.

Generated SVG art under `assets/*.svg` keeps normal text diffs but disables
automatic merge. Attribute rules apply to matching paths going forward; they
don't rewrite existing commits. Verify locally with `git check-attr diff merge
text -- assets/demo.gif`. A fresh clone still transfers full Git blobs already
in history.

## Migration decision

**Do not migrate to Git LFS, rewrite history, remove `assets/demo.gif`, or
replace it automatically.** No LFS server, `.lfsconfig`, `filter=lfs`, history
rewrite, or approval for dropping existing content is in place. Reducing clone
size would require a separate explicit approval; `.gitattributes` alone only
marks current/future media as binary.

If LFS migration is approved, it must be a coordinated project change, not a
side effect of this item. Candidate work (not performed): provision remote LFS
+ quota, verify `git-lfs`, change only relevant attributes to
`filter=lfs diff=lfs merge=lfs -text`, test recovery of every converted blob,
then migrate history for `assets/demo.gif` (and any other chosen generated
media) with `git lfs migrate import` or an equivalent rewritten repository,
notify every contributor, recreate clones, and verify artifact rendering. An
alternative worth evaluating is moving regenerated release/demo videos out of
source Git history to a release artifact or object store; source history should
not keep growing with generated media. Neither requires rewriting history
*unless* past size reduction is explicitly requested.

No existing committed content is changed by `.gitattributes`; nothing here
requires a history rewrite.
