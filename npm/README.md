# Diarist

Store and retrieve encrypted project memory for AI agents. Install Python 3.10+
and [pipx](https://pipx.pypa.io/) before running the launcher.

```sh
npx diarist --help
npx diarist init .
npx diarist record "Use SQLite" --kind decision
npx diarist fetch . --pretty
```

The first run downloads the matching Diarist Python release using pipx.
