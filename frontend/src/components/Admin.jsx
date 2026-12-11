import { useEffect, useState } from 'react'
import { getAdminOverview, getAdminScans } from '../api'
import { useI18n } from '../i18n'

// Stacked bottom -> top. Order checked with the dataviz palette validator (light and dark):
// adjacent pairs stay apart for colour-blind readers, helped by 2px gaps, a legend, tooltips and a table.
const SERIES = [
  { id: 'Malicious', fill: 'fill-red-600 dark:fill-red-400', dot: 'bg-red-600 dark:bg-red-400' },
  { id: 'Unknown', fill: 'fill-slate-500 dark:fill-slate-400', dot: 'bg-slate-500 dark:bg-slate-400' },
  { id: 'Suspicious', fill: 'fill-amber-600 dark:fill-amber-400', dot: 'bg-amber-600 dark:bg-amber-400' },
  { id: 'Safe', fill: 'fill-emerald-600 dark:fill-emerald-400', dot: 'bg-emerald-600 dark:bg-emerald-400' },
]
const KIND_ICON = { url: '🔗', message: '💬', qr: '📷', upi: '📷', email: '📧' }
const DRIFT_TONE = {
  stable: 'bg-emerald-100 text-emerald-800 dark:bg-emerald-500/15 dark:text-emerald-300',
  moderate_shift: 'bg-amber-100 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300',
  significant_shift: 'bg-red-100 text-red-700 dark:bg-red-500/15 dark:text-red-300',
}
const DRIFT_LABEL = { stable: 'Stable', moderate_shift: 'Moderate shift', significant_shift: 'Significant shift', insufficient_data: 'Not enough data yet', no_baseline: 'No baseline' }

function Tile({ label, value, sub }) {
  return (
    <div className="card p-4">
      <div className="text-xs text-slate-500">{label}</div>
      <div className="mt-1 text-2xl font-bold tabular-nums">{value}</div>
      {sub && <div className="mt-0.5 text-xs text-slate-500">{sub}</div>}
    </div>
  )
}

function DailyChart({ daily }) {
  const { t, verdict, lang } = useI18n()
  const [hover, setHover] = useState(null)
  const [table, setTable] = useState(false)
  const W = 720, H = 190, L = 34, B = 22, T = 8
  const totals = daily.map(d => SERIES.reduce((a, s) => a + d[s.id], 0))
  const max = Math.max(4, ...totals)
  const step = Math.pow(10, Math.floor(Math.log10(max)))
  const top = Math.ceil(max / step) * step
  const ticks = [0, top / 2, top]
  const bw = (W - L) / daily.length
  const barW = Math.max(2, Math.min(28, bw - 2))
  const y = (v) => T + (H - T - B) * (1 - v / top)
  const fmt = (d) => new Date(`${d}T00:00:00`).toLocaleDateString(lang === 'en' ? 'en-IN' : `${lang}-IN`, { day: 'numeric', month: 'short' })
  const labelEvery = Math.ceil(daily.length / 8)
  return (
    <div className="card p-5">
      <div className="flex flex-wrap items-center gap-3">
        <h3 className="font-semibold">{t('Scans per day, by verdict')}</h3>
        <ul className="flex flex-wrap gap-3 text-xs text-slate-600 dark:text-slate-300" aria-label={t('Legend')}>
          {[...SERIES].reverse().map(s => <li key={s.id} className="flex items-center gap-1.5"><span className={`h-2.5 w-2.5 rounded-sm ${s.dot}`} />{verdict(s.id)}</li>)}
        </ul>
        <button className="ml-auto text-xs underline" onClick={() => setTable(!table)} aria-pressed={table}>{table ? t('Show chart') : t('Show table')}</button>
      </div>
      {table ? (
        <div className="mt-3 max-h-72 overflow-auto">
          <table className="w-full text-left text-xs tabular-nums">
            <thead className="sticky top-0 bg-white text-slate-500 dark:bg-slate-900"><tr><th className="py-1 font-medium">{t('Date')}</th>{[...SERIES].reverse().map(s => <th key={s.id} className="px-2 font-medium">{verdict(s.id)}</th>)}<th className="px-2 font-medium">{t('Total')}</th></tr></thead>
            <tbody>{daily.map((d, i) => (
              <tr key={d.date} className="border-t border-slate-200 dark:border-slate-800"><td className="py-1">{fmt(d.date)}</td>{[...SERIES].reverse().map(s => <td key={s.id} className="px-2">{d[s.id]}</td>)}<td className="px-2 font-semibold">{totals[i]}</td></tr>
            ))}</tbody>
          </table>
        </div>
      ) : (
        <div className="relative mt-3">
          <svg viewBox={`0 0 ${W} ${H}`} className="h-auto w-full" role="img" aria-label={t('Scans per day, by verdict')} onMouseLeave={() => setHover(null)}>
            {ticks.map(v => (
              <g key={v}>
                <line x1={L} x2={W} y1={y(v)} y2={y(v)} className="stroke-slate-200 dark:stroke-slate-800" strokeWidth="1" />
                <text x={L - 6} y={y(v) + 3} textAnchor="end" className="fill-slate-500 text-[10px] tabular-nums">{v}</text>
              </g>
            ))}
            {daily.map((d, i) => {
              const x = L + i * bw + (bw - barW) / 2
              let acc = 0
              const segs = SERIES.filter(s => d[s.id] > 0)
              return (
                <g key={d.date}>
                  {segs.map((s, k) => {
                    const y0 = y(acc), y1 = y(acc + d[s.id])
                    acc += d[s.id]
                    const h = Math.max(1, y0 - y1 - (k < segs.length - 1 ? 2 : 0)) // 2px gap between segments
                    const isTop = k === segs.length - 1
                    const r = isTop ? Math.min(4, barW / 2, h) : 0
                    const yt = isTop ? y1 : y1 + 2
                    const path = `M${x},${yt + h} V${yt + r} Q${x},${yt} ${x + r},${yt} H${x + barW - r} Q${x + barW},${yt} ${x + barW},${yt + r} V${yt + h} Z`
                    return <path key={s.id} d={path} className={s.fill} />
                  })}
                  <rect x={L + i * bw} y={T} width={bw} height={H - T - B} fill="transparent" onMouseEnter={() => setHover(i)} onFocus={() => setHover(i)} />
                  {i % labelEvery === 0 && <text x={x + barW / 2} y={H - 6} textAnchor="middle" className="fill-slate-500 text-[10px]">{fmt(d.date)}</text>}
                </g>
              )
            })}
            {hover !== null && <line x1={L + hover * bw + bw / 2} x2={L + hover * bw + bw / 2} y1={T} y2={H - B} className="pointer-events-none stroke-slate-400" strokeWidth="1" strokeDasharray="3 3" />}
          </svg>
          {hover !== null && (
            <div className="pointer-events-none absolute top-0 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs shadow-lg dark:border-slate-700 dark:bg-slate-900"
              style={{ left: `${Math.min(75, ((L + hover * bw) / W) * 100)}%` }}>
              <div className="font-semibold">{fmt(daily[hover].date)} · {t('{n} scans', { n: totals[hover] })}</div>
              {[...SERIES].reverse().map(s => <div key={s.id} className="flex items-center gap-1.5"><span className={`h-2 w-2 rounded-sm ${s.dot}`} />{verdict(s.id)}<span className="ml-auto pl-3 tabular-nums">{daily[hover][s.id]}</span></div>)}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export default function Admin() {
  const { t, verdict, lang } = useI18n()
  const [days, setDays] = useState(30)
  const [data, setData] = useState(null)
  const [scans, setScans] = useState([])
  const [error, setError] = useState('')
  useEffect(() => {
    let live = true
    Promise.all([getAdminOverview(days), getAdminScans(25)])
      .then(([o, s]) => { if (live) { setData(o); setScans(s.items); setError('') } })
      .catch(e => { if (live) setError(e.message) })
    return () => { live = false }
  }, [days])
  const n = (x) => (x ?? 0).toLocaleString(lang === 'en' ? 'en-IN' : `${lang}-IN`)
  if (error) return <section className="mx-auto max-w-6xl px-4 py-12"><p role="alert" className="card p-6 text-red-600">{error}</p></section>
  if (!data) return <section className="mx-auto max-w-6xl px-4 py-12 text-slate-500" aria-live="polite">{t('Loading...')}</section>
  const s = data.scans, u = data.users, dr = data.drift
  const flagged = s.by_verdict.Malicious + s.by_verdict.Suspicious
  return (
    <section className="mx-auto max-w-6xl space-y-6 px-4 py-10" aria-labelledby="admin-title">
      <div className="flex flex-wrap items-center gap-3">
        <h1 id="admin-title" className="text-2xl font-bold">{t('Admin dashboard')}</h1>
        <div className="ml-auto flex rounded-lg border border-slate-300 p-0.5 text-xs dark:border-slate-700" role="group" aria-label={t('Time range')}>
          {[7, 30, 90].map(d => (
            <button key={d} onClick={() => setDays(d)} aria-pressed={days === d}
              className={`rounded-md px-2.5 py-1 ${days === d ? 'bg-indigo-600 text-white' : 'hover:bg-slate-100 dark:hover:bg-slate-800'}`}>{t('{n} days', { n: d })}</button>
          ))}
        </div>
        <a href="#" className="btn-ghost py-1.5 text-sm">{t('Back to scanner')}</a>
      </div>
      <p className="text-xs text-slate-500">{t('Only counts and versions are shown here. What people scanned is never included.')}</p>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Tile label={t('Scans')} value={n(s.total)} sub={t('{a} from accounts · {g} from guests', { a: n(s.from_accounts), g: n(s.from_guests) })} />
        <Tile label={t('Flagged')} value={s.total ? `${Math.round((flagged / s.total) * 100)}%` : '–'} sub={`${verdict('Malicious')} ${n(s.by_verdict.Malicious)} · ${verdict('Suspicious')} ${n(s.by_verdict.Suspicious)}`} />
        <Tile label={t('Average risk score')} value={s.average_risk ?? '–'} sub={`${verdict('Unknown')} ${n(s.by_verdict.Unknown)} · ${verdict('Safe')} ${n(s.by_verdict.Safe)}`} />
        <Tile label={t('Users')} value={n(u.total)} sub={t('{new} new · {opt} saving history', { new: n(u.new_in_window), opt: n(u.history_opt_in) })} />
      </div>

      <DailyChart daily={s.daily} />

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="card p-5">
          <h3 className="font-semibold">{t('What people scan')}</h3>
          <ul className="mt-3 space-y-2 text-sm">
            {Object.entries(s.by_kind).map(([k, c]) => (
              <li key={k} className="flex items-center gap-2"><span aria-hidden="true">{KIND_ICON[k] || '🔎'}</span>{t({ url: 'Link', message: 'SMS / WhatsApp', qr: 'QR code', email: 'Email' }[k] || k)}<span className="ml-auto tabular-nums">{n(c)}</span></li>
            ))}
            {!Object.keys(s.by_kind).length && <li className="text-slate-500">{t('No scans in this period.')}</li>}
          </ul>
        </div>

        <div className="card p-5">
          <h3 className="font-semibold">{t('Threat intelligence')}</h3>
          <ul className="mt-3 space-y-2 text-sm">
            {data.threat_intel.map(p => (
              <li key={p.provider} className="flex items-center gap-2">
                <span className={`shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-bold ${p.enabled ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-500/15 dark:text-emerald-300' : 'bg-slate-200 text-slate-600 dark:bg-slate-700 dark:text-slate-300'}`}>
                  {p.enabled ? `✓ ${t('On')}` : `○ ${t('Off')}`}
                </span>
                {p.provider}
                {!p.enabled && p.needs_key && <span className="ml-auto shrink-0 text-xs text-slate-500">{t('needs an API key')}</span>}
              </li>
            ))}
          </ul>
        </div>

        <div className="card p-5">
          <h3 className="font-semibold">{t('Model health')}</h3>
          <dl className="mt-3 space-y-2 text-sm">
            <div className="flex gap-2"><dt className="text-slate-500">{t('Model version')}</dt><dd className="ml-auto font-mono text-xs">{data.versions.model}</dd></div>
            <div className="flex gap-2"><dt className="text-slate-500">{t('Scoring version')}</dt><dd className="ml-auto font-mono text-xs">{data.versions.scoring}</dd></div>
            <div className="flex items-center gap-2"><dt className="text-slate-500">{t('Score drift')}</dt>
              <dd className="ml-auto"><span className={`rounded-full px-2 py-0.5 text-xs font-bold ${DRIFT_TONE[dr.status] || 'bg-slate-200 text-slate-600 dark:bg-slate-700 dark:text-slate-300'}`}>{t(DRIFT_LABEL[dr.status] || dr.status)}</span></dd></div>
            <div className="flex gap-2"><dt className="text-slate-500">PSI</dt><dd className="ml-auto tabular-nums">{dr.psi ?? '–'}</dd></div>
            <div className="flex gap-2"><dt className="text-slate-500">{t('Live ML scores')}</dt><dd className="ml-auto tabular-nums">{n(dr.n_live)}</dd></div>
          </dl>
          <p className="mt-3 text-xs text-slate-500">{t('Drift compares live model scores with the test set. It needs at least 100 scored links; PSI under 0.10 is stable, over 0.25 means the model should be retrained.')}</p>
        </div>
      </div>

      <div className="card overflow-x-auto p-5">
        <h3 className="font-semibold">{t('Latest scans')}</h3>
        <table className="mt-3 w-full text-left text-xs">
          <thead className="text-slate-500"><tr>
            <th className="py-1 pr-2 font-medium">{t('Time')}</th><th className="px-2 font-medium">{t('Type')}</th><th className="px-2 font-medium">{t('Verdict')}</th>
            <th className="px-2 font-medium">{t('Score')}</th><th className="px-2 font-medium">{t('Source')}</th><th className="px-2 font-medium">{t('Versions')}</th><th className="px-2 font-medium">{t('Scan ID')}</th>
          </tr></thead>
          <tbody>{scans.map(x => (
            <tr key={x.scan_id} className="border-t border-slate-200 dark:border-slate-800">
              <td className="py-1.5 pr-2 whitespace-nowrap">{new Date(x.scanned_at).toLocaleString(lang === 'en' ? 'en-IN' : `${lang}-IN`, { dateStyle: 'short', timeStyle: 'short' })}</td>
              <td className="px-2" aria-label={x.kind}>{KIND_ICON[x.kind] || '🔎'}</td>
              <td className="px-2">{verdict(x.verdict)}</td>
              <td className="px-2 tabular-nums">{x.risk_score}</td>
              <td className="px-2">{t(x.source === 'account' ? 'Account' : 'Guest')}</td>
              <td className="px-2 font-mono">{x.scoring_version}{x.model_version ? ` · ${x.model_version}` : ''}</td>
              <td className="px-2 font-mono text-slate-500">{x.scan_id.slice(0, 8)}</td>
            </tr>
          ))}</tbody>
        </table>
      </div>
    </section>
  )
}
