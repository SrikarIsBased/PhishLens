// Language support (English, Hindi, Telugu).
// - Interface text: UI dictionaries in ./locales/ui.js, keyed by the English string, with {var} placeholders.
// - Scan results: the API returns English plus a template key and params for every piece of evidence;
//   the translated templates come from GET /api/i18n/{lang} (one catalog shared with the PDF report).
// Anything missing falls back to English, never to a blank.
import { createContext, createElement, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import { UI } from './locales/ui'

export const LANGS = [
  { id: 'en', label: 'English' },
  { id: 'hi', label: 'हिन्दी' },
  { id: 'te', label: 'తెలుగు' },
]

const fill = (s, vars) => (vars ? s.replace(/\{(\w+)\}/g, (m, k) => (k in vars ? String(vars[k]) : m)) : s)

const catalogs = {}
function loadCatalog(lang) {
  if (lang === 'en') return Promise.resolve(null)
  catalogs[lang] ??= fetch(`/api/i18n/${lang}`).then(r => (r.ok ? r.json() : null)).catch(() => null)
  return catalogs[lang]
}

export function makeT(lang, catalog) {
  const ui = UI[lang] || {}
  const values = catalog?.values || {}
  const t = (s, vars) => fill(ui[s] || s, vars)
  return {
    lang,
    t,
    verdict: (v) => values[v] || ui[v] || v,
    evidence: (e) => {
      if (!catalog) return { label: e.label, detail: e.detail }
      const tpl = catalog.details[e.key || e.label]
      let detail = e.detail
      if (tpl) {
        const params = Object.fromEntries(Object.entries(e.params || {}).map(([k, v]) => [k, typeof v === 'string' ? (values[v] || v) : v]))
        const out = fill(tpl, params)
        if (!/\{\w+\}/.test(out)) detail = out // a missing value keeps the English sentence
      }
      return { label: catalog.labels[e.label] || e.label, detail }
    },
    rec: (r) => catalog?.recommendations[r] || r,
  }
}

const I18n = createContext(makeT('en', null))

export function I18nProvider({ lang, children }) {
  const [loaded, setLoaded] = useState({})
  useEffect(() => {
    let live = true
    loadCatalog(lang).then(c => { if (live) setLoaded(prev => ({ ...prev, [lang]: c })) })
    document.documentElement.lang = lang
    return () => { live = false }
  }, [lang])
  const catalog = loaded[lang] ?? null
  const value = useMemo(() => makeT(lang, catalog), [lang, catalog])
  return createElement(I18n.Provider, { value }, children)
}

export const useI18n = () => useContext(I18n)

/** Language preference: a choice made now wins, then the account setting, then this browser's last choice. */
export function useLanguage(user, saveToAccount) {
  const [stored] = useState(() => {
    const saved = localStorage.getItem('pl-lang')
    if (LANGS.some(l => l.id === saved)) return saved
    const nav = (navigator.language || 'en').slice(0, 2)
    return LANGS.some(l => l.id === nav) ? nav : 'en'
  })
  const [chosen, setChosen] = useState(null)
  const lang = chosen || user?.language || stored
  const setLang = useCallback((l) => {
    setChosen(l)
    localStorage.setItem('pl-lang', l)
    if (user) saveToAccount(l)
  }, [user, saveToAccount])
  return [lang, setLang]
}
