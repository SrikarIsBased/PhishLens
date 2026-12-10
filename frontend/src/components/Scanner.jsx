import { useEffect, useRef, useState } from 'react'
import { clearServerHistory, getScan, getServerHistory, scanEmail, scanMessage, scanQr, scanUrl } from '../api'
import { EMAIL_EXAMPLES, MESSAGE_EXAMPLES, QR_EXAMPLES, URL_EXAMPLES } from '../examples'
import ResultView from './ResultView'
import History from './History'
import { addToHistory, clearHistory, loadHistory } from '../history'

const TABS = [
  { id: 'url', label: '🔗 Link' },
  { id: 'message', label: '💬 SMS / WhatsApp' },
  { id: 'qr', label: '📷 QR code' },
  { id: 'email', label: '📧 Email' },
]

export default function Scanner({ user }) {
  const [tab, setTab] = useState('message')
  const [url, setUrl] = useState('')
  const [text, setText] = useState('')
  const [file, setFile] = useState(null)
  const [preview, setPreview] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)
  const [lang, setLang] = useState(() => localStorage.getItem('pl-lang') || 'en')
  const changeLang = (l) => { setLang(l); localStorage.setItem('pl-lang', l) }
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
    setTimeout(() => document.getElementById('result')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50)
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
      setError(e.message.includes('Failed to fetch') ? 'Cannot reach the PhishLens API. Is the backend running on port 8000?' : e.message)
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
        <div className="mb-5 flex gap-1 rounded-xl bg-slate-100 p-1 dark:bg-slate-800/60">
          {TABS.map(t => (
            <button key={t.id} onClick={() => { setTab(t.id); setResult(null); setError('') }}
              className={`flex-1 rounded-lg px-3 py-2 text-sm font-semibold transition ${tab === t.id ? 'bg-white text-slate-900 shadow dark:bg-slate-900 dark:text-white' : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'}`}>
              {t.label}
            </button>
          ))}
        </div>

        <form onSubmit={submit} className="space-y-4">
          {tab === 'url' && (
            <>
              <input className="field font-mono" placeholder="Paste a suspicious link, e.g. http://sbi-kyc-update.online/login"
                value={url} onChange={e => setUrl(e.target.value)} autoFocus />
              <Examples items={URL_EXAMPLES} onPick={v => { setUrl(v); run(() => scanUrl(v)) }} />
            </>
          )}
          {tab === 'message' && (
            <>
              <textarea className="field min-h-36" placeholder="Paste the SMS, WhatsApp or email text you received..."
                value={text} onChange={e => setText(e.target.value)} autoFocus />
              <Examples items={MESSAGE_EXAMPLES} onPick={v => { setText(v); run(() => scanMessage(v)) }} />
            </>
          )}
          {tab === 'qr' && (
            <>
              <div onClick={() => fileInput.current?.click()}
                onDragOver={e => e.preventDefault()}
                onDrop={e => { e.preventDefault(); pickFile(e.dataTransfer.files?.[0]) }}
                className="flex min-h-40 cursor-pointer flex-col items-center justify-center gap-2 rounded-xl border-2 border-dashed border-slate-300 p-6 text-center text-sm text-slate-500 hover:border-indigo-500 dark:border-slate-700">
                {preview
                  ? <img src={preview} alt="QR preview" className="max-h-48 rounded-lg" />
                  : <><span className="text-3xl">📷</span><span>Drop a QR screenshot or photo here, or click to choose</span><span className="text-xs">Works with UPI payment QRs and link QRs</span></>}
                <input ref={fileInput} type="file" accept="image/*" className="hidden" onChange={e => pickFile(e.target.files?.[0])} />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-slate-500">Try a demo:</span>
                {QR_EXAMPLES.map(ex => <button type="button" key={ex.src} className="chip" onClick={() => loadQrExample(ex)}>{ex.label}</button>)}
              </div>
            </>
          )}
          {tab === 'email' && (
            <>
              <div className="flex flex-wrap items-center gap-3 rounded-xl border-2 border-dashed border-slate-300 p-4 text-sm dark:border-slate-700"
                onDragOver={e => e.preventDefault()}
                onDrop={e => { e.preventDefault(); const f = e.dataTransfer.files?.[0]; if (f) { setEmailFile(f); setEmailRaw('') } }}>
                <button type="button" className="btn-ghost" onClick={() => emailInput.current?.click()}>📎 Choose .eml file</button>
                <span className="text-slate-500">{emailFile ? emailFile.name : 'or drop it here, or paste the full source below'}</span>
                {emailFile && <button type="button" className="text-xs underline" onClick={() => setEmailFile(null)}>remove</button>}
                <input ref={emailInput} type="file" accept=".eml,message/rfc822,text/plain" className="hidden"
                  onChange={e => { const f = e.target.files?.[0]; if (f) { setEmailFile(f); setEmailRaw('') } }} />
              </div>
              {!emailFile && (
                <textarea className="field min-h-36 font-mono text-xs" value={emailRaw} onChange={e => setEmailRaw(e.target.value)}
                  placeholder={'Paste the original message with headers.\nGmail: ⋮ → Show original. Outlook: File → Properties → Internet headers.'} />
              )}
              <p className="text-xs text-slate-500">Attachments are never opened: we only read their names and types.</p>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-slate-500">Try a demo:</span>
                {EMAIL_EXAMPLES.map(ex => <button type="button" key={ex.src} className="chip" onClick={() => loadEmailExample(ex)}>{ex.label}</button>)}
              </div>
            </>
          )}
          <button className="btn-primary w-full" disabled={loading}>
            {loading ? <><Spinner /> Analysing...</> : 'Scan now'}
          </button>
        </form>
        {error && <p className="mt-4 rounded-xl bg-red-50 p-3 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-300">{error}</p>}
      </div>

      {result && <div className="mt-6"><ResultView result={result} lang={lang} setLang={changeLang} onReset={() => setResult(null)} /></div>}
      <History items={history} onOpen={openHistory} onClear={clearAll} where={serverHistory ? 'saved to your account' : 'stored only in this browser'} />
    </section>
  )
}

function Examples({ items, onPick }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-xs text-slate-500">Try an example:</span>
      {items.map(ex => <button type="button" key={ex.label} className="chip" onClick={() => onPick(ex.value)}>{ex.label}</button>)}
    </div>
  )
}

function Spinner() {
  return <span className="h-4 w-4 animate-spin rounded-full border-2 border-white/40 border-t-white" />
}
