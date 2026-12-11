// Printable report (save as PDF from the print dialog) and a short shareable summary, in the user's language.
import { makeT } from './i18n'

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))

const COLORS = { Malicious: '#dc2626', Suspicious: '#d97706', Safe: '#059669', Unknown: '#64748b' }
const KIND = { email: 'email', message: 'message', qr: 'QR code', upi: 'UPI request', url: 'link' }

export function summaryText(r, i18n = makeT('en', null)) {
  const { t, verdict, evidence } = i18n
  const top = r.evidence.filter((e) => e.weight > 0).slice(0, 3).map((e) => `• ${evidence(e).label}`).join('\n')
  return `⚠️ ${t('PhishLens check: this {what} is {verdict} ({score}/100).', { what: t(KIND[r.kind] || 'link'), verdict: verdict(r.verdict).toUpperCase(), score: r.risk_score })}\n${top}\n\n` +
    t('Never share OTP/UPI PIN. Lost money? Call 1930 or visit cybercrime.gov.in')
}

export function buildReportHtml(r, i18n = makeT('en', null)) {
  const { t, verdict, evidence, rec, lang } = i18n
  const locale = lang === 'en' ? 'en-IN' : `${lang}-IN`
  const when = new Date(r.scanned_at || Date.now()).toLocaleString(locale, { dateStyle: 'long', timeStyle: 'short' })
  const d = r.details || {}
  const rows = r.evidence.map((e) => {
    const x = evidence(e)
    return `<tr><td>${esc(x.label)}</td><td>${esc(x.detail)}</td><td class="n">${e.weight > 0 ? '+' : ''}${e.weight || ''}</td></tr>`
  }).join('')
  const facts = [
    ['Scanned', r.kind === 'qr' ? `${t('QR code')} (${r.qr_kind})` : t(KIND[r.kind] || r.kind)],
    ['Content', r.decoded || r.input],
    d.host && ['Website', d.host],
    d.final_url && ['Short link leads to', d.final_url],
    d.domain_age?.created && ['Domain registered', t('Registered {date} ({days} days ago)', { date: d.domain_age.created, days: d.domain_age.age_days })],
    d.payee_vpa && ['UPI payee', d.payee_vpa],
    d.payee_name && ['Payee name shown', d.payee_name],
    d.amount && ['Amount requested', `₹${d.amount}`],
    d.from?.address && ['From', `${d.from.name ? d.from.name + ' ' : ''}<${d.from.address}>`],
    d.subject && ['Subject', d.subject],
    d.urls?.length && ['Links in message', d.urls.join(', ')],
    d.upi_ids?.length && ['UPI IDs in message', d.upi_ids.join(', ')],
    d.phones?.length && ['Phone numbers in message', d.phones.join(', ')],
  ].filter(Boolean).map(([k, v]) => `<tr><th>${esc(t(k))}</th><td>${esc(v)}</td></tr>`).join('')
  const v = r.versions || {}
  const meta = [
    r.scan_id && `${t('Scan ID')}: <code>${esc(r.scan_id)}</code>`,
    v.scoring && `${t('Scoring version')}: ${esc(v.scoring)}`,
    v.model && `${t('Model version')}: ${esc(v.model)}`,
  ].filter(Boolean).join(' · ')

  return `<!doctype html><html lang="${esc(lang)}"><head><meta charset="utf-8"><title>${esc(t('PhishLens scan report'))} – ${esc(verdict(r.verdict))}</title>
<style>
body{font:14px/1.6 system-ui,"Segoe UI","Nirmala UI","Noto Sans Devanagari","Noto Sans Telugu",sans-serif;color:#0f172a;max-width:780px;margin:32px auto;padding:0 20px}
h1{font-size:22px;margin:0}.muted{color:#64748b}.badge{display:inline-block;padding:6px 14px;border-radius:999px;color:#fff;font-weight:700;background:${COLORS[r.verdict] || '#64748b'}}
table{width:100%;border-collapse:collapse;margin:8px 0 20px}th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid #e2e8f0}
th{width:200px;color:#475569;font-weight:600}td.n{text-align:right;white-space:nowrap}h2{font-size:15px;margin:24px 0 4px;letter-spacing:.02em;color:#475569}
.box{border:1px solid #c7d2fe;background:#eef2ff;border-radius:12px;padding:12px 16px}code,td{word-break:break-word}
@media print{button{display:none}}
</style></head><body>
<div style="display:flex;justify-content:space-between;align-items:center;gap:12px"><h1>🔎 ${esc(t('PhishLens scan report'))}</h1><button id="print">${esc(t('Print / Save as PDF'))}</button></div>
<p class="muted">${esc(t('Scanned on {date}', { date: when }))}${meta ? `<br>${meta}` : ''}</p>
<p><span class="badge">${esc(verdict(r.verdict))} · ${r.risk_score}/100</span></p>
<h2>${esc(t('What was checked'))}</h2><table>${facts}</table>
<h2>${esc(t('Evidence'))}</h2><table><tr><th>${esc(t('Signal'))}</th><th>${esc(t('Why it matters'))}</th><th class="n">${esc(t('Points'))}</th></tr>${rows}</table>
<h2>${esc(t('Recommended actions'))}</h2><ul>${r.recommendations.map((x) => `<li>${esc(rec(x))}</li>`).join('')}</ul>
<h2>${esc(t('If you lost money or shared details'))}</h2>
<div class="box"><ol>
<li>${esc(t('Call 1930 (National Cyber Crime Helpline) immediately. The first hours matter for freezing the money.'))}</li>
<li>${esc(t('File a complaint at cybercrime.gov.in → "Report Financial Fraud". Attach this report, screenshots of the message, and your bank/UPI transaction ID.'))}</li>
<li>${esc(t('Call your bank to block cards / UPI and change net-banking passwords.'))}</li>
<li>${esc(t('Report the sender number on sancharsaathi.gov.in → Chakshu.'))}</li>
</ol></div>
<p class="muted" style="margin-top:24px">${esc(t('PhishLens is an automated tool and can be wrong. This report explains the signals it found; it is not a legal finding.'))}</p>
</body></html>`
}

export function openReport(r, i18n) {
  const html = buildReportHtml(r, i18n)
  const w = window.open('', '_blank')
  if (w) {
    w.document.write(html)
    w.document.close()
    // wired from here, not an inline onclick, so it works under a strict Content-Security-Policy
    w.document.getElementById('print')?.addEventListener('click', () => w.print())
    return
  }
  // popup blocked: download the report as a file instead
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([html], { type: 'text/html' }))
  a.download = `phishlens-report-${r.scan_id || Date.now()}.html`
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 5000)
}
