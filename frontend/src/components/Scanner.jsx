import { useEffect, useRef, useState } from 'react'
import { clearServerHistory, getScan, getServerHistory, scanEmail, scanMessage, scanQr, scanUrl } from '../api'
import { EMAIL_EXAMPLES, MESSAGE_EXAMPLES, QR_EXAMPLES, URL_EXAMPLES } from '../examples'
import ResultView from './ResultView'
import History from './History'
import { addToHistory, clearHistory, loadHistory } from '../history'
import { useI18n } from '../i18n'

const TABS = [
  { id: 'url', icon: '🔗', label: 'Link' },
  { id: 'message', icon: '💬', label: 'SMS / WhatsApp' },
  { id: 'qr', icon: '📷', label: 'QR code' },
  { id: 'email', icon: '📧', label: 'Email' },
]

export default function Scanner({ user }) {
  const { t } = useI18n()
  const [tab, setTab] = useState('message')
  const [url, setUrl] = useState('')
  const [text, setText] = useState('')
  const [file, setFile] = useState(null)
  const [preview, setPreview] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)
  const [history, setHistory] = useState(loadHistory)
  const serverHistory = !!user?.history_opt_in
  const refreshServerHistory = () => getServerHistory()
    .then(d => setHistory(d.items.map(s => ({ id: s.scan_id, at: s.scanned_at, result: s, server: true }))))
    .catch(() => {})
  useEffect(() => {
    if (serverHistory) refreshServerHistory()
    else setHistory(loadHistory())
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [serverHistory])
  const fileInput = useRef(null)
  const showResult = (r) => {
    setResult(r)
    setTimeout(() => {
      const el = document.getElementById('result')
      el?.scrollIntoView({ behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' })
      el?.focus({ preventScroll: true })
    }, 50)
  }
  const openHistory = async (h) => {
    try {
      const r = h.server ? await getScan(h.id) : h.result
      setTab(r.kind === 'upi' ? 'qr' : r.kind); showResult(r)
    } catch (e) { setError(e.message) }
  }
  const clearAll = async () => {
    if (serverHistory) { await clearServerHistory().catch(() => {}); setHistory([]) }
    else setHistory(clearHistory())
  }

  const run = async (fn) => {
    setLoading(true); setError(''); setResult(null)
    try {
      const r = await fn()
      showResult(r)
      if (serverHistory) refreshServerHistory()
      else setHistory(addToHistory(r))
    } catch (e) {
      setError(e.message.includes('Failed to fetch') ? t('Cannot reach the PhishLens service. Check your connection and try again.') : e.message)
    } finally { setLoading(false) }
  }

  // Deep links: /?url=... or /?text=... (used by the browser extension's "Full explanation")
  const didInit = useRef(false)
  useEffect(() => {
    if (didInit.current) return
    didInit.current = true
    const q = new URLSearchParams(window.location.search)
    const u = q.get('url'), t = q.get('text')
    if (u) { setTab('url'); setUrl(u); run(() => scanUrl(u)) }
    else if (t) { setTab('message'); setText(t); run(() => scanMessage(t)) }
    if (u || t) window.history.replaceState(null, '', window.location.pathname)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const pickFile = (f) => {
    if (!f) return
    setFile(f); setPreview(URL.createObjectURL(f))
  }

  const loadQrExample = async (ex) => {
    const blob = await fetch(ex.src).then(r => r.blob())
    const f = new File([blob], ex.src.split('/').pop(), { type: blob.type })
    pickFile(f)
    run(() => scanQr(f))
  }

  const [emailFile, setEmailFile] = useState(null)
  const [emailRaw, setEmailRaw] = useState('')
  const emailInput = useRef(null)
  const loadEmailExample = async (ex) => {
    const text = await fetch(ex.src).then(r => r.text())
    setEmailFile(null); setEmailRaw(text)
    run(() => scanEmail(new File([text], ex.src.split('/').pop(), { type: 'message/rfc822' })))
  }
  const emailPayload = () => emailFile || (emailRaw.trim() && new File([emailRaw], 'pasted.eml', { type: 'message/rfc822' }))

  const submit = (e) => {
    e.preventDefault()
    if (tab === 'email' && emailPayload()) run(() => scanEmail(emailPayload()))
    if (tab === 'url' && url.trim()) run(() => scanUrl(url.trim()))
    if (tab === 'message' && text.trim()) run(() => scanMessage(text.trim()))
    if (tab === 'qr' && file) run(() => scanQr(file))
  }

  return (
    <section id="scan" className="mx-auto max-w-4xl px-4 py-12">
      <div className="card p-6">
        <div className="mb-5 grid grid-cols-2 gap-1 rounded-xl bg-slate-100 p-1 sm:flex dark:bg-slate-800/60" role="tablist" aria-label={t('What do you want to check?')}>
          {TABS.map(x => (
            <button key={x.id} role="tab" aria-selected={tab === x.id} onClick={() => { setTab(x.id); setResult(null); setError('') }}
              className={`flex-1 rounded-lg px-3 py-2 text-sm font-semibold transition ${tab === x.id ? 'bg-white text-slate-900 shadow dark:bg-slate-900 dark:text-white' : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'}`}>
              <span aria-hidden="true">{x.icon}</span> {t(x.label)}
            </button>
          ))}
        </div>

        <form onSubmit={submit} className="space-y-4">
          {tab === 'url' && (
            <>
              <input className="field font-mono" aria-label={t('Link to check')} placeholder={t('Paste a suspicious link, e.g. {example}', { example: 'http://sbi-kyc-update.online/login' })}
                value={url} onChange={e => setUrl(e.target.value)} autoFocus />
              <Examples items={URL_EXAMPLES} onPick={v => { setUrl(v); run(() => scanUrl(v)) }} />
            </>
          )}
          {tab === 'message' && (
            <>
              <textarea className="field min-h-36" aria-label={t('Message to check')} placeholder={t('Paste the SMS, WhatsApp or email text you received...')}
                value={text} onChange={e => setText(e.target.value)} autoFocus />
              <Examples items={MESSAGE_EXAMPLES} onPick={v => { setText(v); run(() => scanMessage(v)) }} />
            </>
          )}
          {tab === 'qr' && (
            <>
              <div onClick={() => fileInput.current?.click()}
                onDragOver={e => e.preventDefault()}
                onDrop={e => { e.preventDefault(); pickFile(e.dataTransfer.files?.[0]) }}
                role="button" tabIndex={0} onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput.current?.click() } }}
                className="flex min-h-40 cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed border-slate-300 p-6 text-center text-sm text-slate-500 hover:border-indigo-500 dark:border-slate-700">
                {preview
                  ? <img src={preview} alt={t('QR preview')} className="max-h-48 rounded-lg" />
                  : <><span className="text-3xl" aria-hidden="true">📷</span><span>{t('Drop a QR screenshot or photo here, or click to choose')}</span><span className="text-xs">{t('Works with UPI payment QRs and link QRs')}</span></>}
                <input ref={fileInput} type="file" accept="image/*" className="hidden" onChange={e => pickFile(e.target.files?.[0])} />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-slate-500">{t('Try a demo:')}</span>
                {QR_EXAMPLES.map(ex => <button type="button" key={ex.src} className="chip" onClick={() => loadQrExample(ex)}>{t(ex.label)}</button>)}
              </div>
            </>
          )}
          {tab === 'email' && (
            <>
              <div className="flex flex-wrap items-center gap-3 rounded-xl border-2 border-dashed border-slate-300 p-4 text-sm dark:border-slate-700"
                onDragOver={e => e.preventDefault()}
                onDrop={e => { e.preventDefault(); const f = e.dataTransfer.files?.[0]; if (f) { setEmailFile(f); setEmailRaw('') } }}>
                <button type="button" className="btn-ghost" onClick={() => emailInput.current?.click()}>📎 {t('Choose .eml file')}</button>
                <span className="text-slate-500">{emailFile ? emailFile.name : t('or drop it here, or paste the full source below')}</span>
                {emailFile && <button type="button" className="text-xs underline" onClick={() => setEmailFile(null)}>{t('remove')}</button>}
                <input ref={emailInput} type="file" accept=".eml,message/rfc822,text/plain" className="hidden"
                  onChange={e => { const f = e.target.files?.[0]; if (f) { setEmailFile(f); setEmailRaw('') } }} />
              </div>
              {!emailFile && (
                <textarea className="field min-h-36 font-mono text-xs" value={emailRaw} onChange={e => setEmailRaw(e.target.value)}
                  aria-label={t('Email source')} placeholder={t('Paste the original message with headers.') + '\n' + t('Gmail: ⋮ → Show original. Outlook: File → Properties → Internet headers.')} />
              )}
              <p className="text-xs text-slate-500">{t('Attachments are never opened: we only read their names and types.')}</p>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-slate-500">{t('Try a demo:')}</span>
                {EMAIL_EXAMPLES.map(ex => <button type="button" key={ex.src} className="chip" onClick={() => loadEmailExample(ex)}>{t(ex.label)}</button>)}
              </div>
            </>
          )}
          <button className="btn-primary w-full" disabled={loading}>
            {loading ? <><Spinner /> {t('Analysing...')}</> : t('Scan now')}
          </button>
        </form>
        {error && <p role="alert" className="mt-4 rounded-xl bg-red-50 p-3 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-300">{error}</p>}
      </div>

      <div aria-live="polite">{loading && <span className="sr-only">{t('Analysing...')}</span>}</div>
      {result && <div className="mt-6"><ResultView result={result} onReset={() => setResult(null)} /></div>}
      <History items={history} onOpen={openHistory} onClear={clearAll} where={serverHistory ? t('saved to your account') : t('stored only in this browser')} />
    </section>
  )
}

function Examples({ items, onPick }) {
  const { t } = useI18n()
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-xs text-slate-500">{t('Try an example:')}</span>
      {items.map(ex => <button type="button" key={ex.label} className="chip" onClick={() => onPick(ex.value)}>{t(ex.label)}</button>)}
    </div>
  )
}

function Spinner() {
  return <span aria-hidden="true" className="h-4 w-4 animate-spin rounded-full border-2 border-white/40 border-t-white" />
}
