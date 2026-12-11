import { useI18n } from '../i18n'

const DOT = { 'Malicious': 'bg-red-500', Suspicious: 'bg-amber-500', 'Safe': 'bg-emerald-500', Unknown: 'bg-slate-400' }
const ICON = { url: '🔗', message: '💬', qr: '📷', upi: '📷', email: '📧' }


function ago(iso, t, lang) {
  const s = (Date.now() - new Date(iso).getTime()) / 1000
  if (s < 60) return t('just now')
  if (s < 3600) return t('{n} min ago', { n: Math.floor(s / 60) })
  if (s < 86400) return t('{n} h ago', { n: Math.floor(s / 3600) })
  return new Date(iso).toLocaleDateString(lang === 'en' ? 'en-IN' : `${lang}-IN`)
}

export default function History({ items, onOpen, onClear, where }) {
  const { t, verdict, lang } = useI18n()
  if (!items.length) return null
  const counts = items.reduce((a, h) => ({ ...a, [h.result.verdict]: (a[h.result.verdict] || 0) + 1 }), {})
  return (
    <div className="card mt-6 p-5">
      <div className="flex flex-wrap items-center gap-3">
        <h3 className="font-semibold">{t('Your recent scans')}</h3>
        <span className="text-xs text-slate-500">
          {Object.entries(counts).map(([v, n]) => `${n} ${verdict(v)}`).join(' · ')} · {where}
        </span>
        <button onClick={onClear} className="ml-auto cursor-pointer text-xs text-slate-500 underline hover:text-red-500">{t('Clear')}</button>
      </div>
      <ul className="mt-3 divide-y divide-slate-200 dark:divide-slate-800">
        {items.map((h) => (
          <li key={h.id}>
            <button onClick={() => onOpen(h)} className="flex w-full cursor-pointer items-center gap-3 py-2 text-left text-sm hover:text-indigo-600 dark:hover:text-indigo-400">
              <span role="img" aria-label={verdict(h.result.verdict)} className={`h-2.5 w-2.5 shrink-0 rounded-full ${DOT[h.result.verdict] || DOT.Unknown}`} />
              <span aria-hidden="true">{ICON[h.result.kind] || '🔎'}</span>
              <span className="min-w-0 flex-1 truncate">{h.result.decoded || h.result.input || t('(image)')}</span>
              <span className="shrink-0 tabular-nums text-slate-500">{h.result.risk_score}</span>
              <span className="w-20 shrink-0 text-right text-xs text-slate-400">{ago(h.at, t, lang)}</span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  )
}
