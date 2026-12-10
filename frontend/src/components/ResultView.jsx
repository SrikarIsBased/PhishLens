import { useState } from 'react'
import { LANGS, tr } from '../i18n'
import { openReport, summaryText } from '../report'

function Actions({ result }) {
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(summaryText(result))
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch { /* clipboard blocked: ignore */ }
  }
  const share = () => navigator.share({ title: 'PhishLens warning', text: summaryText(result) }).catch(() => {})
  return (
    <div className="mt-6 flex flex-wrap gap-2 border-t border-slate-200 pt-4 dark:border-slate-800">
      <button className="btn-ghost" onClick={() => openReport(result)}>📄 Download report (PDF)</button>
      <button className="btn-ghost" onClick={copy}>{copied ? '✅ Copied' : '📋 Copy warning for family'}</button>
      {navigator.share && <button className="btn-ghost" onClick={share}>📤 Share</button>}
    </div>
  )
}

const VERDICT_STYLE = {
  'Malicious': { ring: 'text-red-500', badge: 'bg-red-100 text-red-700 dark:bg-red-500/15 dark:text-red-300', icon: '⛔', blurb: 'Very likely a scam. Do not interact.' },
  Suspicious: { ring: 'text-amber-500', badge: 'bg-amber-100 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300', icon: '⚠️', blurb: 'Several warning signs. Verify before acting.' },
  'Safe': { ring: 'text-emerald-500', badge: 'bg-emerald-100 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300', icon: '✅', blurb: 'Verified or long-established. No scam signals found.' },
  Unknown: { ring: 'text-slate-400', badge: 'bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200', icon: '❔', blurb: 'No strong warning signs, but we could not confirm it is safe.' },
}

function Gauge({ score, verdict }) {
  const s = VERDICT_STYLE[verdict] || VERDICT_STYLE.Unknown
  const r = 52, c = 2 * Math.PI * r
  return (
    <div className="relative h-36 w-36 shrink-0">
      <svg viewBox="0 0 120 120" className="h-full w-full -rotate-90">
        <circle cx="60" cy="60" r={r} strokeWidth="10" className="fill-none stroke-slate-200 dark:stroke-slate-800" />
        <circle cx="60" cy="60" r={r} strokeWidth="10" strokeLinecap="round" stroke="currentColor"
          className={`fill-none transition-all duration-700 ${s.ring}`}
          strokeDasharray={c} strokeDashoffset={c - (c * score) / 100} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-4xl font-bold tabular-nums">{score}</span>
        <span className="text-xs text-slate-500">risk / 100</span>
      </div>
    </div>
  )
}

function Highlighted({ text, highlights }) {
  if (!highlights?.length) return <p className="whitespace-pre-wrap">{text}</p>
  const parts = []
  let pos = 0
  // merge overlapping spans
  const merged = []
  for (const h of highlights) {
    const last = merged[merged.length - 1]
    if (last && h.start < last.end) { last.end = Math.max(last.end, h.end); last.labels.add(h.label) }
    else merged.push({ ...h, labels: new Set([h.label]) })
  }
  merged.forEach((h, i) => {
    if (h.start > pos) parts.push(<span key={`t${i}`}>{text.slice(pos, h.start)}</span>)
    parts.push(
      <mark key={`h${i}`} title={[...h.labels].join(' • ')}
        className="cursor-help rounded bg-red-200/70 px-0.5 text-red-900 underline decoration-red-500 decoration-wavy underline-offset-4 dark:bg-red-500/25 dark:text-red-200">
        {text.slice(h.start, h.end)}
      </mark>)
    pos = h.end
  })
  if (pos < text.length) parts.push(<span key="end">{text.slice(pos)}</span>)
  return <p className="whitespace-pre-wrap leading-7">{parts}</p>
}

function EvidenceItem({ e, t }) {
  const positive = e.weight > 0
  const tone = e.weight < 0 ? 'bg-emerald-500' : e.weight >= 30 ? 'bg-red-500' : e.weight >= 15 ? 'bg-amber-500' : e.weight > 0 ? 'bg-yellow-400' : 'bg-slate-400'
  return (
    <li className="flex gap-3 py-3">
      <span className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${tone}`} />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold">{t(e.label)}</span>
          {e.category === 'ml' && <span className="rounded bg-indigo-100 px-1.5 py-0.5 text-[10px] font-bold uppercase text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300">ML</span>}
          {e.category === 'brand' && <span className="rounded bg-fuchsia-100 px-1.5 py-0.5 text-[10px] font-bold uppercase text-fuchsia-700 dark:bg-fuchsia-500/20 dark:text-fuchsia-300">Brand</span>}
          <span className={`ml-auto text-xs tabular-nums ${positive ? 'text-red-500' : 'text-emerald-500'}`}>
            {e.weight > 0 ? `+${e.weight}` : e.weight < 0 ? e.weight : ''}
          </span>
        </div>
        <p className="text-sm text-slate-600 dark:text-slate-400">{e.detail}</p>
      </div>
    </li>
  )
}

const AUTH_TONE = {
  pass: 'bg-emerald-100 text-emerald-700 dark:bg-emerald-500/15 dark:text-emerald-300',
  fail: 'bg-red-100 text-red-700 dark:bg-red-500/15 dark:text-red-300',
  softfail: 'bg-amber-100 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300',
}

const INTEL_TONE = {
  listed: ['⛔', 'Listed', 'bg-red-100 text-red-700 dark:bg-red-500/15 dark:text-red-300'],
  suspicious: ['⚠️', 'Reported', 'bg-amber-100 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300'],
  not_listed: ['○', 'Not listed', 'bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200'],
  error: ['…', 'Unavailable', 'bg-slate-200 text-slate-500 dark:bg-slate-800 dark:text-slate-400'],
  skipped: ['…', 'Skipped', 'bg-slate-200 text-slate-500 dark:bg-slate-800 dark:text-slate-400'],
}

function IntelPanel({ items }) {
  return (
    <div className="mt-6 rounded-xl bg-slate-100 p-4 text-sm dark:bg-slate-800/60">
      <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Threat intelligence</div>
      <ul className="mt-2 space-y-1.5">
        {items.map((r, i) => {
          const [icon, label, tone] = INTEL_TONE[r.status] || INTEL_TONE.skipped
          return (
            <li key={i} className="flex flex-wrap items-center gap-2">
              <span className={`rounded-full px-2 py-0.5 text-xs font-bold ${tone}`}>{icon} {label}</span>
              <span className="font-medium">{r.provider}</span>
              {r.detail && <span className="text-xs text-slate-500">{r.detail}</span>}
              {r.reference?.startsWith('https://') && <a className="text-xs text-indigo-600 underline dark:text-indigo-400" href={r.reference} target="_blank" rel="noreferrer noopener">record</a>}
            </li>
          )
        })}
      </ul>
      <p className="mt-2 text-xs text-slate-500">Not being on a blocklist does not mean safe: new scam sites appear every hour.</p>
    </div>
  )
}

function EmailPanel({ d }) {
  const auth = d.authentication || {}
  const row = (label, value) => value ? (
    <div className="grid grid-cols-[6.5rem_1fr] gap-2"><dt className="text-slate-500">{label}</dt><dd className="min-w-0 break-all">{value}</dd></div>
  ) : null
  return (
    <div className="mt-6 grid gap-3 sm:grid-cols-2">
      <div className="rounded-xl bg-slate-100 p-4 text-sm dark:bg-slate-800/60">
        <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Sender</div>
        <dl className="space-y-1">
          {row('From', <>{d.from?.name && <b>{d.from.name} </b>}<span className="font-mono text-xs">&lt;{d.from?.address}&gt;</span></>)}
          {row('Reply-To', d.reply_to?.length ? <span className="font-mono text-xs">{d.reply_to.join(', ')}</span> : null)}
          {row('Return-Path', d.return_path && <span className="font-mono text-xs">{d.return_path}</span>)}
          {row('Subject', d.subject)}
          {row('Date', d.date)}
        </dl>
      </div>
      <div className="rounded-xl bg-slate-100 p-4 text-sm dark:bg-slate-800/60">
        <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500">Authentication (reported by the receiving server)</div>
        <div className="flex flex-wrap gap-2">
          {['spf', 'dkim', 'dmarc'].map(k => (
            <span key={k} className={`rounded-full px-2.5 py-1 text-xs font-bold uppercase ${AUTH_TONE[auth[k]] || 'bg-slate-200 text-slate-700 dark:bg-slate-700 dark:text-slate-200'}`}>
              {k} {auth[k] || 'n/a'}
            </span>
          ))}
        </div>
        <div className="mb-1 mt-4 text-xs font-semibold uppercase tracking-wide text-slate-500">Attachments (not opened)</div>
        {d.attachments?.length
          ? <ul className="space-y-1">{d.attachments.map((a, i) => (
            <li key={i} className="flex gap-2 text-xs"><span>📎</span><span className="break-all font-mono">{a.filename}</span><span className="ml-auto shrink-0 text-slate-500">{a.content_type}</span></li>
          ))}</ul>
          : <p className="text-xs text-slate-500">None</p>}
      </div>
    </div>
  )
}

export default function ResultView({ result, onReset, lang = 'en', setLang }) {
  const t = (x) => tr(lang, x)
  const s = VERDICT_STYLE[result.verdict] || VERDICT_STYLE.Unknown
  const details = result.details || {}
  return (
    <div className="card animate-[fadeIn_.3s_ease] p-6" id="result">
      <div className="flex flex-col items-center gap-6 sm:flex-row">
        <Gauge score={result.risk_score} verdict={result.verdict} />
        <div className="flex-1 text-center sm:text-left">
          <span className={`inline-flex items-center gap-2 rounded-full px-3 py-1 text-sm font-bold ${s.badge}`}>{s.icon} {t(result.verdict)}</span>
          <p className="mt-2 text-lg font-medium">{t(s.blurb)}</p>
          {result.kind === 'qr' && result.decoded && (
            <p className="mt-2 break-all text-sm text-slate-500">QR contains ({result.qr_kind.toUpperCase()}): <code className="text-slate-800 dark:text-slate-200">{result.decoded}</code></p>
          )}
          {result.kind === 'url' && <p className="mt-1 break-all text-sm text-slate-500">{details.host}</p>}
          {result.ml && <p className="mt-1 text-xs text-slate-500">ML phishing probability: {(result.ml.phishing_probability * 100).toFixed(1)}%</p>}
        </div>
        <div className="flex flex-col items-end gap-2 self-start">
          {setLang && (
            <div className="flex rounded-lg border border-slate-300 p-0.5 text-xs dark:border-slate-700" role="group" aria-label="Explanation language">
              {LANGS.map(l => (
                <button key={l.id} onClick={() => setLang(l.id)}
                  className={`cursor-pointer rounded-md px-2 py-1 ${lang === l.id ? 'bg-indigo-600 text-white' : 'hover:bg-slate-100 dark:hover:bg-slate-800'}`}>{l.label}</button>
              ))}
            </div>
          )}
          {onReset && <button className="btn-ghost" onClick={onReset}>New scan</button>}
        </div>
      </div>

      {(result.kind === 'upi' || result.qr_kind === 'upi') && (
        <div className="mt-6 grid grid-cols-2 gap-3 rounded-xl bg-slate-100 p-4 text-sm sm:grid-cols-4 dark:bg-slate-800/60">
          <div><div className="text-xs text-slate-500">Pays to</div><div className="break-all font-mono">{details.payee_vpa || '—'}</div></div>
          <div><div className="text-xs text-slate-500">Display name</div><div>{details.payee_name || '—'}</div></div>
          <div><div className="text-xs text-slate-500">Amount</div><div>{details.amount ? `₹${details.amount}` : 'Not set'}</div></div>
          <div><div className="text-xs text-slate-500">Note</div><div>{details.note || '—'}</div></div>
        </div>
      )}

      {(details.redirect_chain?.length > 1 || details.domain_age) && (
        <div className="mt-6 grid gap-3 sm:grid-cols-2">
          {details.domain_age && (
            <div className="rounded-xl bg-slate-100 p-4 text-sm dark:bg-slate-800/60">
              <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Domain age (live RDAP lookup)</div>
              <div className="mt-1 font-medium">
                {details.domain_age.status === 'ok' && `Registered ${details.domain_age.created} (${details.domain_age.age_days.toLocaleString()} days ago)`}
                {details.domain_age.status === 'not_found' && 'No registration record found'}
                {details.domain_age.status === 'unavailable' && 'Not available for this domain ending'}
                {details.domain_age.status === 'ok_no_date' && 'Registered (date not published)'}
              </div>
            </div>
          )}
          {details.redirect_chain?.length > 1 && (
            <div className="rounded-xl bg-slate-100 p-4 text-sm sm:col-span-2 dark:bg-slate-800/60">
              <div className="text-xs font-semibold uppercase tracking-wide text-slate-500">Where the short link really goes</div>
              <ol className="mt-2 space-y-1">
                {details.redirect_chain.map((u, i) => (
                  <li key={i} className="flex gap-2 break-all font-mono text-xs">
                    <span className="text-slate-400">{i === 0 ? '●' : '↳'}</span>{u}
                  </li>
                ))}
              </ol>
            </div>
          )}
        </div>
      )}

      {details.threat_intel?.length > 0 && <IntelPanel items={details.threat_intel} />}

      {result.kind === 'email' && <EmailPanel d={details} />}

      {(result.kind === 'message' || result.kind === 'email') && result.input && (
        <div className="mt-6">
          <h3 className="mb-2 text-sm font-semibold uppercase tracking-wide text-slate-500">{t('Message, with suspicious parts highlighted')}</h3>
          <div className="rounded-xl bg-slate-100 p-4 text-sm dark:bg-slate-800/60">
            <Highlighted text={result.input} highlights={result.highlights} />
          </div>
        </div>
      )}

      <div className="mt-6 grid gap-6 lg:grid-cols-5">
        <div className="lg:col-span-3">
          <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('Why we think so')} ({result.evidence.length})</h3>
          {result.evidence.length === 0
            ? <p className="py-3 text-sm text-slate-500">No warning signs matched.</p>
            : <ul className="divide-y divide-slate-200 dark:divide-slate-800">{result.evidence.map((e, i) => <EvidenceItem key={i} e={e} t={t} />)}</ul>}
        </div>
        <div className="lg:col-span-2">
          <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('What you should do')}</h3>
          <ul className="mt-3 space-y-2">
            {result.recommendations.map((r, i) => (
              <li key={i} className="flex gap-2 rounded-xl bg-indigo-50 p-3 text-sm dark:bg-indigo-500/10"><span>👉</span><span>{t(r)}</span></li>
            ))}
          </ul>
        </div>
      </div>

      {result.links?.length > 0 && (
        <div className="mt-6">
          <h3 className="text-sm font-semibold uppercase tracking-wide text-slate-500">{t('Links found in the message')}</h3>
          <ul className="mt-2 space-y-2">
            {result.links.map((l, i) => {
              const ls = VERDICT_STYLE[l.verdict] || VERDICT_STYLE.Unknown
              return (
                <li key={i} className="flex items-center gap-3 rounded-xl border border-slate-200 p-3 text-sm dark:border-slate-800">
                  <span className={`rounded-full px-2 py-0.5 text-xs font-bold ${ls.badge}`}>{l.risk_score}</span>
                  <code className="break-all">{l.input}</code>
                  <span className="ml-auto shrink-0 text-xs text-slate-500">{l.evidence.filter(e => e.weight > 0).length} signals</span>
                </li>
              )
            })}
          </ul>
        </div>
      )}
      <Actions result={result} />
    </div>
  )
}
