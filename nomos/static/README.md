# Vendored for the web view

`cytoscape-3.35.0.min.js` is Cytoscape.js 3.35.0 (MIT, `cytoscape-LICENSE`),
`dist/cytoscape.min.js` from the npm package, unchanged. Its npm integrity is

    sha512-sMvBIXiGMnhkCaWz2R06FwF/27MNlS+Tqvi17foO9UhnUg3XGZccKjxsvEqQFAQYMSSZmN5SxYzUYlQ0DOJJ3g==

of the tarball; `tests/test_web.py` checks the file's own SHA-256. Nomos
serves it from its own origin, and the item page's policy allows scripts from
there and nowhere else (DESIGN 13.3). To move to another release, replace the
file, its name in `nomos/web.py` and the hash in the test, together.

`graph.js` is Nomos's own: it draws an item's neighbourhood.
