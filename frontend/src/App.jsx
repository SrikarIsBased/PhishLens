import { useEffect, useState } from 'react'
import Scanner from './components/Scanner'
import ModelCard from './components/ModelCard'
import { AccountMenu, AuthDialog } from './components/Account'
import { getMe } from './api'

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
  { icon: '🧠', title: 'Hybrid detection', text: '30+ hand-written scam rules, a machine-learning model trained on 219k real phishing and safe sites, plus live domain-age and short-link checks.' },
  { icon: '🔍', title: 'Explains every verdict', text: 'See exactly which words, links or tricks raised the alarm, with the risky text highlighted.' },
  { icon: '🇮🇳', title: 'Built for Indian scams', text: 'UPI "pay to receive", fake KYC, electricity bill, digital arrest, task jobs and look-alike bank domains.' },
  { icon: '📷', title: 'QR & UPI check', text: 'Upload a QR screenshot to see who really gets paid, and how much, before you scan it in your UPI app.' },
]

export default function App() {
  const [dark, setDark] = useDarkMode()
  const [user, setUser] = useState(null)
  const [authOpen, setAuthOpen] = useState(false)
  useEffect(() => { getMe().then(setUser).catch(() => {}) }, [])
  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-10 border-b border-slate-200 bg-white/80 backdrop-blur dark:border-slate-800 dark:bg-slate-950/80">
        <div className="mx-auto flex max-w-6xl items-center gap-3 px-4 py-3">
          <a href="#" className="flex items-center gap-2 text-lg font-bold">
            <span className="grid h-8 w-8 place-items-center rounded-lg bg-indigo-600 text-white">🔎</span> PhishLens
          </a>
          <nav className="ml-auto flex items-center gap-1 text-sm">
            <a href="#scan" className="hidden rounded-lg px-3 py-2 hover:bg-slate-100 sm:inline dark:hover:bg-slate-800">Scan</a>
            <a href="#how" className="hidden rounded-lg px-3 py-2 hover:bg-slate-100 sm:inline dark:hover:bg-slate-800">How it works</a>
            <button onClick={() => setDark(!dark)} aria-label="Toggle dark mode"
              className="rounded-lg px-3 py-2 hover:bg-slate-100 dark:hover:bg-slate-800">{dark ? '☀️' : '🌙'}</button>
            {user
              ? <AccountMenu user={user} setUser={setUser} />
              : <button onClick={() => setAuthOpen(true)} className="btn-primary px-4 py-2">Sign in</button>}
          </nav>
        </div>
      </header>

      <section className="relative overflow-hidden">
        <div className="absolute inset-0 -z-10 bg-[radial-gradient(ellipse_at_top,rgba(99,102,241,0.18),transparent_60%)]" />
        <div className="mx-auto max-w-4xl px-4 pb-4 pt-16 text-center">
          <span className="rounded-full border border-indigo-300 bg-indigo-50 px-3 py-1 text-xs font-semibold text-indigo-700 dark:border-indigo-500/40 dark:bg-indigo-500/10 dark:text-indigo-300">
            Free • No sign-up needed • Explainable
          </span>
          <h1 className="mt-5 text-4xl font-extrabold tracking-tight sm:text-6xl">
            See through <span className="bg-gradient-to-r from-indigo-500 to-fuchsia-500 bg-clip-text text-transparent">scams</span> before you click.
          </h1>
          <p className="mx-auto mt-5 max-w-2xl text-lg text-slate-600 dark:text-slate-400">
            Paste a suspicious link, SMS or WhatsApp message, or upload a UPI QR code. PhishLens tells you how risky it is, <em>why</em>, and what to do next.
          </p>
          <div className="mt-8 flex justify-center gap-3">
            <a href="#scan" className="btn-primary px-6 py-3 text-base">Check something now</a>
            <a href="#how" className="btn-ghost px-6 py-3 text-base">How it works</a>
          </div>
        </div>
      </section>

      <Scanner user={user} />
      {authOpen && <AuthDialog onClose={() => setAuthOpen(false)} onSignedIn={(u) => { setUser(u); setAuthOpen(false) }} />}

      <section id="how" className="mx-auto max-w-6xl px-4 py-12">
        <h2 className="text-center text-3xl font-bold">How PhishLens works</h2>
        <div className="mt-8 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {FEATURES.map(f => (
            <div key={f.title} className="card p-5">
              <div className="text-3xl">{f.icon}</div>
              <h3 className="mt-3 font-semibold">{f.title}</h3>
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{f.text}</p>
            </div>
          ))}
        </div>
        <ModelCard />
      </section>

      <footer className="border-t border-slate-200 py-8 text-center text-sm text-slate-500 dark:border-slate-800">
        <p>Already lost money? Call <b>1930</b> or report at <a className="underline" href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">cybercrime.gov.in</a>.</p>
        <p className="mt-1">PhishLens is a hackathon prototype. Always verify with the official organisation.</p>
      </footer>
    </div>
  )
}
