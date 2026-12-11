"""Server-side translations of evidence, advice and verdicts (Hindi, Telugu).

The API keeps returning English; each evidence item carries `key` + `params`, and clients render
it in the user's language with the catalog served at /api/i18n/{lang}. The PDF report uses
`localize()` directly.
"""
import json
import re
from functools import lru_cache
from pathlib import Path

LANGS = ("en", "hi", "te")
_DIR = Path(__file__).parent / "locales"


@lru_cache(maxsize=None)
def catalog(lang: str) -> dict:
    if lang not in LANGS or lang == "en":
        return {"labels": {}, "details": {}, "recommendations": {}, "values": {}}
    return json.loads((_DIR / f"{lang}.json").read_text(encoding="utf-8"))


def placeholders(s: str) -> set[str]:
    return set(re.findall(r"\{(\w+)\}", s))


def localize_evidence(e: dict, lang: str) -> dict:
    c = catalog(lang)
    out = dict(e)
    out["label"] = c["labels"].get(e["label"], e["label"])
    tpl = c["details"].get(e.get("key") or e["label"])
    if tpl:
        params = {k: c["values"].get(v, v) if isinstance(v, str) else v for k, v in (e.get("params") or {}).items()}
        try:
            out["detail"] = tpl.format(**params)
        except (KeyError, IndexError, ValueError):
            pass  # keep English rather than show a broken sentence
    return out


def localize(result: dict, lang: str) -> dict:
    """A translated copy of a scan result (input and URLs are left as they are)."""
    if lang not in LANGS or lang == "en":
        return result
    c = catalog(lang)
    out = dict(result)
    out["evidence"] = [localize_evidence(e, lang) for e in result.get("evidence", [])]
    out["recommendations"] = [c["recommendations"].get(r, r) for r in result.get("recommendations", [])]
    out["verdict_label"] = c["values"].get(result.get("verdict"), result.get("verdict"))
    return out
