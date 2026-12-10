"""Print score + ML probability for a set of real-world and fake URLs (sanity check for false positives)."""
import sys
import warnings
from pathlib import Path

warnings.filterwarnings("ignore")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.scoring import score_url  # noqa: E402

SAFE = [
    "https://github.com/login", "https://wikipedia.org", "https://www.gitam.edu",
    "https://stackoverflow.com/questions/123/how-to", "https://news.ycombinator.com/item?id=1",
    "https://docs.python.org/3/", "https://mail.google.com", "https://www.zomato.com/hyderabad",
    "https://www.swiggy.com", "https://www.irctc.co.in/nget/train-search",
    "https://login.microsoftonline.com", "https://www.youtube.com/watch?v=abc",
    "https://www.linkedin.com/in/someone", "https://www.hdfcbank.com/personal/pay/cards",
    "https://www.makemytrip.com/flights/", "https://www.myntra.com/shoes",
]
BAD = [
    "http://sbi-kyc-update.online/login", "https://paytrn-rewards.xyz/claim", "https://bit.ly/3xKycUpd8",
    "http://185.220.101.45/hdfcbank", "https://secure-update-account.com", "https://kyc-verify-now.in",
    "http://hdfc-netbanking-secure.top/login.php", "https://amaz0n-offers.shop/deal",
    "https://icici.bank-verify-kyc.com/", "http://xn--pytm-qra.com/",
    "https://flipkart-bigbillion-sale.store/", "http://free-recharge-jio.cyou/",
]

if __name__ == "__main__":
    for group, urls in (("SAFE", SAFE), ("BAD", BAD)):
        print(group)
        for u in urls:
            r = score_url(u)
            p = r["ml"]["phishing_probability"] if r.get("ml") else None
            print(f"  {r['risk_score']:>3} {r['verdict']:<12} ml={p}  {u}")
