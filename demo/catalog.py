"""Machine-readable catalog of the demo fronts for the end-to-end harness (host/e2e/site_cases.py).

    from demo.catalog import CATALOG     # list of dicts: id, host, kind, entry, start, pages, done_path, done_text

Each page: {path, fields: {input name: field type}, next}. Field type "empty" = nothing may be typed there
(the card security code). The pages are static: a valid form opens `next` with a plain GET (no POST).
"""
try:
    from .fronts import ADDRESS_FORM, CATALOG  # noqa: F401  (python -m / package import)
except ImportError:
    from fronts import ADDRESS_FORM, CATALOG  # noqa: F401
