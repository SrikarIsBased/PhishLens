"""Combine rule evidence and the ML probability into one explainable verdict."""
from __future__ import annotations

from .rules import Evidence, analyze_message, analyze_upi, analyze_url
from .ml import url_phish_probability


def clamp(x: float) -> int:
    return int(max(0, min(100, round(x))))


def verdict_for(score: int, inconclusive: bool = False) -> str:
    if inconclusive:
        return "Inconclusive"
    if score >= 60:
        return "High Risk"
    if score >= 30:
        return "Suspicious"
    return "Low Risk"


def recommendations(evidence: list[Evidence], verdict: str, kind: str) -> list[str]:
    labels = " ".join(e.label.lower() for e in evidence)
    recs: list[str] = []
    if verdict in ("High Risk", "Suspicious"):
        recs.append("Do not click the link, reply, or call any number in it.")
    if "otp" in labels or "secret code" in labels:
        recs.append("Never share an OTP, UPI PIN, CVV or password with anyone, even someone claiming to be from your bank.")
    if "pay to receive" in labels or kind == "upi":
        recs.append("Remember: entering your UPI PIN or scanning a QR always SENDS money. You never need it to receive money.")
    if "remote-access" in labels:
        recs.append("Do not install AnyDesk, TeamViewer or any APK someone sends you. Uninstall it if you already did.")
    if "kyc" in labels or "brand" in labels or "look-alike" in labels:
        recs.append("Open your bank or app directly (type the address yourself or use the official app) instead of using the link.")
    if "police" in labels:
        recs.append("There is no such thing as a 'digital arrest'. Hang up and call 1930 or your local police station.")
    if verdict == "High Risk":
        recs.append("If you already shared details or paid: call 1930 (National Cyber Crime Helpline) or report at cybercrime.gov.in, and inform your bank immediately.")
        recs.append("Report the sender number on Sanchar Saathi (sancharsaathi.gov.in → Chakshu).")
    if verdict == "Low Risk":
        recs.append("No strong scam signals found, but stay careful: verify unexpected requests through an official channel.")
    if verdict == "Inconclusive":
        recs.append("We could not decide. Paste the full message or link, and verify with the organisation through its official website or app.")
    return recs


def _finish(kind: str, input_text: str, evidence: list[Evidence], score: int, extra: dict, inconclusive=False) -> dict:
    v = verdict_for(score, inconclusive)
    evidence = sorted(evidence, key=lambda e: -e.weight)
    return {
        "kind": kind,
        "input": input_text,
        "verdict": v,
        "risk_score": score,
        "evidence": [e.to_dict() for e in evidence],
        "recommendations": recommendations(evidence, v, kind),
        **extra,
    }


def score_url(url: str) -> dict:
    url = url.strip()
    if url.lower().startswith("upi://"):
        return score_upi(url)
    ev, info = analyze_url(url)
    rule = sum(e.weight for e in ev)
    trusted = any(e.category == "trust" for e in ev)
    prob = url_phish_probability(info.get("url", url))
    ml = None
    if prob is not None:
        ml = {"phishing_probability": round(prob, 3)}
        if not trusted:
            if prob >= 0.5:
                ev.append(Evidence("ML model flags this URL", f"Our URL classifier (trained on 235k labelled URLs) rates it {prob:.0%} phishing-like.",
                                   int(prob * 30), "ml"))
            else:
                ev.append(Evidence("ML model: looks normal", f"URL classifier rates it {prob:.0%} phishing-like.", 0, "ml"))
    if trusted:
        score = clamp(rule)
    elif prob is None:
        score = clamp(rule)
    else:
        rule_pos = max(rule, 0)
        score = clamp(max(rule_pos, 0.55 * rule_pos + 0.45 * prob * 100) + (10 if prob > 0.9 and rule_pos > 0 else 0))
    signals = [e for e in ev if e.weight > 0]
    inconclusive = (not signals and prob is not None and 0.35 <= prob < 0.5 and not trusted)
    return _finish("url", url, ev, score, {"details": info, "ml": ml}, inconclusive)


def score_upi(uri: str) -> dict:
    ev, info = analyze_upi(uri)
    score = clamp(sum(e.weight for e in ev))
    return _finish("upi", uri, ev, score, {"details": info, "ml": None})


def score_message(text: str) -> dict:
    ev, info = analyze_message(text)
    msg_score = sum(e.weight for e in ev)
    url_results = [score_url(u) for u in info["urls"][:3]]
    worst = max((r["risk_score"] for r in url_results), default=0)
    if url_results:
        worst_r = max(url_results, key=lambda r: r["risk_score"])
        if worst_r["risk_score"] >= 30:
            ev.append(Evidence("Suspicious link inside message",
                               f"{worst_r['input']} scored {worst_r['risk_score']}/100 ({worst_r['verdict']}).",
                               0, "link", info["url_spans"][:3]))
    score = clamp(max(msg_score, worst) + (0.35 * min(msg_score, worst)))
    words = len(text.split())
    inconclusive = words < 4 and not ev
    highlights = []
    for e in ev:
        for s in e.spans:
            highlights.append({"start": s[0], "end": s[1], "label": e.label})
    highlights.sort(key=lambda h: h["start"])
    return _finish("message", text, ev, score,
                   {"details": {k: v for k, v in info.items() if k != "url_spans"},
                    "highlights": highlights, "links": url_results, "ml": None}, inconclusive)
