import { useEffect, useRef, useState } from 'react'
import { deleteAccount, login, logout, register, updateMe } from '../api'
import { useI18n } from '../i18n'

export function AuthDialog({ onClose, onSignedIn }) {
  const { t } = useI18n()
  const [mode, setMode] = useState('login')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const dialog = useRef(null)
  useEffect(() => { dialog.current?.showModal() }, [])

  const submit = async (e) => {
    e.preventDefault()
    setBusy(true); setError('')
    try {
      const u = await (mode === 'login' ? login : register)(email, password)
      onSignedIn(u)
    } catch (err) { setError(err.message) } finally { setBusy(false) }
  }

  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby="auth-title"
      className="m-auto w-[min(92vw,26rem)] rounded-2xl bg-white p-0 text-slate-900 shadow-2xl backdrop:bg-slate-950/60 dark:bg-slate-900 dark:text-slate-100">
      <form onSubmit={submit} className="space-y-4 p-6">
        <div className="flex items-center">
          <h2 id="auth-title" className="text-xl font-bold">{mode === 'login' ? t('Sign in') : t('Create account')}</h2>
          <button type="button" onClick={() => dialog.current?.close()} aria-label={t('Close')} className="ml-auto rounded-lg px-2 py-1 hover:bg-slate-100 dark:hover:bg-slate-800">✕</button>
        </div>
        <p className="text-sm text-slate-500">
          {t('An account gives you a higher daily limit and, only if you turn it on, a scan history you can open on any device.')}
        </p>
        <label className="block text-sm font-medium">{t('Email')}
          <input className="field mt-1" type="email" autoComplete="email" required value={email} onChange={e => setEmail(e.target.value)} />
        </label>
        <label className="block text-sm font-medium">{t('Password')}
          <input className="field mt-1" type="password" required minLength={mode === 'register' ? 10 : undefined} maxLength={128}
            autoComplete={mode === 'login' ? 'current-password' : 'new-password'} value={password} onChange={e => setPassword(e.target.value)} />
          {mode === 'register' && <span className="mt-1 block text-xs text-slate-500">{t('At least 10 characters.')}</span>}
        </label>
        {error && <p role="alert" className="rounded-xl bg-red-50 p-3 text-sm text-red-700 dark:bg-red-500/10 dark:text-red-300">{error}</p>}
        <button className="btn-primary w-full" disabled={busy}>{busy ? t('Please wait...') : mode === 'login' ? t('Sign in') : t('Create account')}</button>
        <p className="text-center text-sm text-slate-500">
          {mode === 'login' ? t('New here?') : t('Already have an account?')}{' '}
          <button type="button" className="font-semibold text-indigo-600 underline dark:text-indigo-400"
            onClick={() => { setMode(mode === 'login' ? 'register' : 'login'); setError('') }}>
            {mode === 'login' ? t('Create an account') : t('Sign in')}
          </button>
        </p>
      </form>
    </dialog>
  )
}

export function AccountMenu({ user, setUser }) {
  const { t } = useI18n()
  const [open, setOpen] = useState(false)
  const [msg, setMsg] = useState('')
  const ref = useRef(null)
  useEffect(() => {
    const close = (e) => { if (!ref.current?.contains(e.target)) setOpen(false) }
    document.addEventListener('click', close)
    return () => document.removeEventListener('click', close)
  }, [])

  const toggleHistory = async () => {
    try { setUser(await updateMe({ history_opt_in: !user.history_opt_in })) } catch (e) { setMsg(e.message) }
  }
  const signOut = async () => { await logout().catch(() => {}); setUser(null); setOpen(false) }
  const [confirming, setConfirming] = useState(false)
  const [pw, setPw] = useState('')
  const remove = async (e) => {
    e.preventDefault()
    try { await deleteAccount(pw); setUser(null); setOpen(false) } catch (err) { setMsg(err.message) }
  }

  return (
    <div ref={ref} className="relative">
      <button onClick={() => setOpen(!open)} aria-expanded={open} aria-haspopup="true" aria-label={t('Account: {email}', { email: user.email })}
        className="flex max-w-48 items-center gap-2 rounded-lg px-3 py-2 hover:bg-slate-100 dark:hover:bg-slate-800">
        <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-indigo-600 text-xs font-bold text-white">{user.email[0].toUpperCase()}</span>
        <span className="hidden truncate sm:inline">{user.email}</span>
      </button>
      {open && (
        <div className="card absolute right-0 mt-2 w-72 space-y-3 p-4 text-sm shadow-xl">
          <p className="truncate font-semibold">{user.email}{user.role === 'admin' && <span className="ml-2 rounded bg-indigo-100 px-1.5 text-xs text-indigo-700 dark:bg-indigo-500/20 dark:text-indigo-300">{t('admin')}</span>}</p>
          <label className="flex cursor-pointer items-start gap-3">
            <input type="checkbox" className="mt-1" checked={user.history_opt_in} onChange={toggleHistory} />
            <span>{t('Save my scans to my account')}<span className="block text-xs text-slate-500">{t('Off by default. When off, we keep no copy of what you scan.')}</span></span>
          </label>
          {user.role === 'admin' && <a href="#admin" onClick={() => setOpen(false)} className="btn-ghost block py-1.5 text-center">📊 {t('Admin dashboard')}</a>}
          {msg && <p role="alert" className="text-xs text-red-600">{msg}</p>}
          <div className="flex gap-2 pt-1">
            <button onClick={signOut} className="btn-ghost flex-1 py-1.5">{t('Sign out')}</button>
            <button onClick={() => setConfirming(!confirming)} className="rounded-lg px-2 text-xs text-red-600 underline">{t('Delete account')}</button>
          </div>
          {confirming && (
            <form onSubmit={remove} className="space-y-2 rounded-xl bg-red-50 p-3 dark:bg-red-500/10">
              <p className="text-xs text-red-700 dark:text-red-300">{t('This permanently deletes your account and saved history. Enter your password to confirm.')}</p>
              <input type="password" required autoComplete="current-password" className="field py-1.5" value={pw} onChange={e => setPw(e.target.value)} aria-label={t('Password')} />
              <button className="w-full rounded-lg bg-red-600 py-1.5 font-semibold text-white hover:bg-red-700">{t('Delete permanently')}</button>
            </form>
          )}
        </div>
      )}
    </div>
  )
}
