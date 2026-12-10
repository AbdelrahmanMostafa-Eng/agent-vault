"""Allow ``python -m diarist`` to invoke the CLI."""

from .cli import main

raise SystemExit(main())  # pragma: no cover
