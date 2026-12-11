import { useCallback, useEffect, useState } from 'react'
import Scanner from './components/Scanner'
import ModelCard from './components/ModelCard'
import Admin from './components/Admin'
import { AccountMenu, AuthDialog } from './components/Account'
import { getMe, updateMe } from './api'
import { I18nProvider, LANGS, useI18n, useLanguage } from './i18n'

function useDarkMode() {
  const [dark, setDark] = useState(() => {
    const saved = localStorage.getItem('pl-theme')
    return saved ? saved === 'dark' : window.matchMedia('(prefers-color-scheme: dark)').matches
  })
  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
    localStorage.setItem('pl-theme', dark ? 'dark' : 'light')
  }, [dark])
  return [dark, setDark]
}

const FEATURES = [
  { icon: '🧠', title: 'Hybrid detection', text: '30+ hand-written scam rules, a machine-learning model trained on 219k real phishing and safe sites, threat-intelligence blocklists, plus live domain-age and short-link checks.' },
  { icon: '🔍', title: 'Explains every verdict', text: 'See exactly which words, links or tricks raised the alarm, with the risky text highlighted.' },
  { icon: '🇮🇳', title: 'Built for Indian scams', text: 'UPI "pay to receive", fake KYC, electricity bill, digital arrest, task jobs and look-alike bank domains.' },
  { icon: '📷', title: 'QR, UPI and email', text: 'Upload a QR screenshot to see who really gets paid, or an email to check its sender, links and attachments.' },
]

export function LanguageSwitch({ lang, setLang }) {
  const { t } = useI18n()
  return (
    <div className="flex rounded-lg border border-slate-300 p-0.5 text-xs dark:border-slate-700" role="group" aria-label={t('Language')}>
      {LANGS.map(l => (
        <button key={l.id} onClick={() => setLang(l.id)} lang={l.id} aria-pressed={lang === l.id}
          className={`cursor-pointer rounded-md px-2 py-1 ${lang === l.id ? 'bg-indigo-600 text-white' : 'hover:bg-slate-100 dark:hover:bg-slate-800'}`}>{l.label}</button>
      ))}
    </div>
  )
}

export default function App() {
  const [user, setUser] = useState(null)
  useEffect(() => { getMe().then(setUser).catch(() => {}) }, [])
  const saveLang = useCallback((l) => updateMe({ language: l }).then(setUser).catch(() => {}), [])
  const [lang, setLang] = useLanguage(user, saveLang)
  return (
    <I18nProvider lang={lang}>
      <Page user={user} setUser={setUser} lang={lang} setLang={setLang} />
    </I18nProvider>
  )
}

function Page({ user, setUser, lang, setLang }) {
  const { t } = useI18n()
  const [dark, setDark] = useDarkMode()
  const [authOpen, setAuthOpen] = useState(false)
  const [hash, setHash] = useState(() => window.location.hash)
  useEffect(() => {
    const on = () => setHash(window.location.hash)
    window.addEventListener('hashchange', on)
    return () => window.removeEventListener('hashchange', on)
  }, [])
  const adminView = hash === '#admin' && user?.role === 'admin'
  return (
    <div className="min-h-screen">
      <a href="#scan" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded-lg focus:bg-white focus:px-3 focus:py-2 focus:shadow">{t('Skip to scanner')}</a>
      <header className="sticky top-0 z-10 border-b border-slate-200 bg-white/80 backdrop-blur dark:border-slate-800 dark:bg-slate-950/80">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-2 px-4 py-3">
          <a href="#" className="flex items-center gap-2 text-lg font-bold">
            <span className="grid h-8 w-8 place-items-center rounded-lg bg-indigo-600 text-white" aria-hidden="true">🔎</span> PhishLens
          </a>
          <nav className="ml-auto flex items-center gap-1 text-sm" aria-label={t('Main')}>
            <a href="#scan" className="hidden rounded-lg px-3 py-2 hover:bg-slate-100 md:inline dark:hover:bg-slate-800">{t('Scan')}</a>
            <a href="#how" className="hidden rounded-lg px-3 py-2 hover:bg-slate-100 md:inline dark:hover:bg-slate-800">{t('How it works')}</a>
            <LanguageSwitch lang={lang} setLang={setLang} />
            <button onClick={() => setDark(!dark)} aria-label={t('Toggle dark mode')}
              className="rounded-lg px-3 py-2 hover:bg-slate-100 dark:hover:bg-slate-800">{dark ? '☀️' : '🌙'}</button>
            {user
              ? <AccountMenu user={user} setUser={setUser} />
              : <button onClick={() => setAuthOpen(true)} className="btn-primary px-4 py-2">{t('Sign in')}</button>}
          </nav>
        </div>
      </header>

      {adminView ? <main><Admin /></main> : <main>
        <section className="relative overflow-hidden">
          <div className="absolute inset-0 -z-10 bg-[radial-gradient(ellipse_at_top,rgba(99,102,241,0.18),transparent_60%)]" />
          <div className="mx-auto max-w-4xl px-4 pb-4 pt-12 text-center sm:pt-16">
            <span className="rounded-full border border-indigo-300 bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700 dark:border-indigo-500/40 dark:bg-indigo-500/10 dark:text-indigo-300">
              {t('Free • No sign-up needed • Explainable')}
            </span>
            <h1 className="mt-5 text-3xl font-extrabold tracking-tight sm:text-6xl">
              {t('See through scams before you click.')}
            </h1>
            <p className="mx-auto mt-5 max-w-2xl text-base text-slate-600 sm:text-lg dark:text-slate-400">
              {t('Paste a suspicious link, SMS or WhatsApp message, upload a UPI QR code or an email. PhishLens tells you how risky it is, why, and what to do next.')}
            </p>
            <div className="mt-8 flex flex-wrap justify-center gap-3">
              <a href="#scan" className="btn-primary px-6 py-3 text-base">{t('Check something now')}</a>
              <a href="#how" className="btn-ghost px-6 py-3 text-base">{t('How it works')}</a>
            </div>
          </div>
        </section>

        <Scanner user={user} />
        {authOpen && <AuthDialog onClose={() => setAuthOpen(false)} onSignedIn={(u) => { setUser(u); setAuthOpen(false) }} />}

        <section id="how" className="mx-auto max-w-6xl px-4 py-12">
          <h2 className="text-center text-3xl font-bold">{t('How PhishLens works')}</h2>
          <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {FEATURES.map(f => (
              <div key={f.title} className="card p-5">
                <div className="text-3xl" aria-hidden="true">{f.icon}</div>
                <h3 className="mt-3 font-semibold">{t(f.title)}</h3>
                <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{t(f.text)}</p>
              </div>
            ))}
          </div>
          <ModelCard />
        </section>
      </main>}

      <footer className="border-t border-slate-200 px-4 py-8 text-center text-sm text-slate-500 dark:border-slate-800">
        <p>{t('Already lost money? Call 1930 or report at')} <a className="underline" href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">cybercrime.gov.in</a>.</p>
        <p className="mt-1">{t('PhishLens is an automated tool and can be wrong. Always verify with the official organisation.')}</p>
      </footer>
    </div>
  )
}
