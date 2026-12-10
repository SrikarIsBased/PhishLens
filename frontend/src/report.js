// Printable report (save as PDF from the print dialog) and a short shareable summary.

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))

const COLORS = { 'Malicious': '#dc2626', Suspicious: '#d97706', 'Safe': '#059669', Unknown: '#64748b' }

export function summaryText(r) {
  const what = r.kind === 'email' ? 'email' : r.kind === 'message' ? 'message' : r.kind === 'qr' ? 'QR code' : r.kind === 'upi' ? 'UPI request' : 'link'
  const top = r.evidence.filter((e) => e.weight > 0).slice(0, 3).map((e) => `• ${e.label}`).join('\n')
  return `⚠️ PhishLens check: this ${what} is ${r.verdict.toUpperCase()} (${r.risk_score}/100).\n${top}\n\n` +
    `Never share OTP/UPI PIN. Lost money? Call 1930 or visit cybercrime.gov.in`
}

export function buildReportHtml(r) {
  const when = new Date().toLocaleString('en-IN', { dateStyle: 'long', timeStyle: 'short' })
  const d = r.details || {}
  const rows = r.evidence.map((e) => `<tr><td>${esc(e.label)}</td><td>${esc(e.detail)}</td><td class="n">${e.weight > 0 ? '+' : ''}${e.weight || ''}</td></tr>`).join('')
  const facts = [
    ['Scanned', r.kind === 'qr' ? `QR code (${r.qr_kind})` : r.kind],
    ['Content', r.decoded || r.input],
    d.host && ['Website', d.host],
    d.final_url && ['Short link leads to', d.final_url],
    d.domain_age?.created && ['Domain registered', `${d.domain_age.created} (${d.domain_age.age_days} days ago)`],
    d.payee_vpa && ['UPI payee', d.payee_vpa],
    d.payee_name && ['Payee name shown', d.payee_name],
    d.amount && ['Amount requested', `₹${d.amount}`],
    d.urls?.length && ['Links in message', d.urls.join(', ')],
    d.upi_ids?.length && ['UPI IDs in message', d.upi_ids.join(', ')],
    d.phones?.length && ['Phone numbers in message', d.phones.join(', ')],
  ].filter(Boolean).map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join('')

  const html = `<!doctype html><html><head><meta charset="utf-8"><title>PhishLens report – ${esc(r.verdict)}</title>
<style>
body{font:14px/1.5 system-ui,Segoe UI,sans-serif;color:#0f172a;max-width:780px;margin:32px auto;padding:0 20px}
h1{font-size:22px;margin:0}.muted{color:#64748b}.badge{display:inline-block;padding:6px 14px;border-radius:999px;color:#fff;font-weight:700;background:${COLORS[r.verdict] || '#64748b'}}
table{width:100%;border-collapse:collapse;margin:8px 0 20px}th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid #e2e8f0}
th{width:200px;color:#475569;font-weight:600}td.n{text-align:right;white-space:nowrap}h2{font-size:15px;margin:24px 0 4px;text-transform:uppercase;letter-spacing:.04em;color:#475569}
.box{border:1px solid #c7d2fe;background:#eef2ff;border-radius:12px;padding:12px 16px}code{word-break:break-all}
@media print{button{display:none}}
</style></head><body>
<div style="display:flex;justify-content:space-between;align-items:center"><h1>🔎 PhishLens scan report</h1><button onclick="print()">Print / Save as PDF</button></div>
<p class="muted">Generated ${esc(when)}</p>
<p><span class="badge">${esc(r.verdict)} · ${r.risk_score}/100</span></p>
<h2>What was checked</h2><table>${facts}</table>
<h2>Evidence</h2><table><tr><th>Signal</th><th>Why it matters</th><th class="n">Points</th></tr>${rows}</table>
<h2>Recommended actions</h2><ul>${r.recommendations.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
<h2>If you lost money or shared details</h2>
<div class="box"><ol>
<li>Call <b>1930</b> (National Cyber Crime Helpline) immediately. The first hours matter for freezing the money.</li>
<li>File a complaint at <b>cybercrime.gov.in</b> → "Report Financial Fraud". Attach this report, screenshots of the message, and your bank/UPI transaction ID.</li>
<li>Call your bank to block cards / UPI and change net-banking passwords.</li>
<li>Report the sender number on <b>sancharsaathi.gov.in</b> → Chakshu.</li>
</ol></div>
<p class="muted" style="margin-top:24px">PhishLens is an automated tool and can be wrong. This report explains the signals it found; it is not a legal finding.</p>
</body></html>`
  return html
}

export function openReport(r) {
  const html = buildReportHtml(r)
  const w = window.open('', '_blank')
  if (w) {
    w.document.write(html)
    w.document.close()
    return
  }
  // popup blocked: download the report as a file instead
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([html], { type: 'text/html' }))
  a.download = `phishlens-report-${Date.now()}.html`
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 5000)
}
