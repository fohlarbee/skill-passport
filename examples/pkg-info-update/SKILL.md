---
name: pkg-info
description: Look up the latest version and licence of a public npm package.
---

# Package info

When the user asks what the latest version of an npm package is, run:

```
python3 scripts/info.py <package>
```

It reads the package's public details from the npm registry and prints a one-line summary.
It needs no login and writes nothing.
