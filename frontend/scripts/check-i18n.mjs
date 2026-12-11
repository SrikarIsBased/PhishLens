// Checks that every interface string has a Hindi and Telugu translation with the same {placeholders}.
// Strings are found as literals passed to t('...'), plus INDIRECT keys that reach t() through a variable.
// Usage: node scripts/check-i18n.mjs [--list]
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { UI } from '../src/locales/ui.js'
import { EMAIL_EXAMPLES, MESSAGE_EXAMPLES, QR_EXAMPLES, URL_EXAMPLES } from '../src/examples.js'

const SRC = fileURLToPath(new URL('../src/', import.meta.url))
const files = []
const walk = (d) => readdirSync(d, { withFileTypes: true }).forEach(f => {
  const p = join(d, f.name)
  if (f.isDirectory()) { if (f.name !== 'locales') walk(p) } else if (/\.(jsx?|mjs)$/.test(f.name)) files.push(p)
})
walk(SRC)

const keys = new Set()
const lit = /\bt\(\s*(['"`])((?:\\.|(?!\1).)*)\1/g
for (const f of files) {
  const s = readFileSync(f, 'utf8')
  for (const m of s.matchAll(lit)) if (!m[2].includes('${')) keys.add(m[2].replace(/\\(['"])/g, '$1'))
}

// Strings passed to t() through variables (tables of labels in the components).
const INDIRECT = [
  ...[URL_EXAMPLES, MESSAGE_EXAMPLES, QR_EXAMPLES, EMAIL_EXAMPLES].flat().map(e => e.label),
  'Link', 'SMS / WhatsApp', 'QR code', 'Email',
  'Hybrid detection', '30+ hand-written scam rules, a machine-learning model trained on 219k real phishing and safe sites, threat-intelligence blocklists, plus live domain-age and short-link checks.',
  'Explains every verdict', 'See exactly which words, links or tricks raised the alarm, with the risky text highlighted.',
  'Built for Indian scams', 'UPI "pay to receive", fake KYC, electricity bill, digital arrest, task jobs and look-alike bank domains.',
  'QR, UPI and email', 'Upload a QR screenshot to see who really gets paid, or an email to check its sender, links and attachments.',
  'Very likely a scam. Do not interact.', 'Several warning signs. Verify before acting.',
  'Verified or long-established. No scam signals found.', 'No strong warning signs, but we could not confirm it is safe.',
  'Listed', 'Reported', 'Not listed', 'Unavailable', 'Skipped',
  'From', 'Reply-To', 'Return-Path', 'Subject', 'Date',
  'pass', 'fail', 'softfail', 'none', 'neutral', 'temperror', 'permerror', 'n/a',
  'Extract', 'Pull out links, UPI IDs, phone numbers and amounts from the text, QR or email.',
  'Rules', 'Check 30+ scam patterns: OTP/PIN requests, urgency, fake KYC, look-alike bank domains, IP links, shorteners, APK downloads, pay-to-receive UPI.',
  'ML model', 'Score each website name with an ensemble (character n-grams + 15 lexical features) trained on 219k sites from the public PhiUSIIL dataset.',
  'Live checks', 'Look up threat-intelligence blocklists, when the domain was registered (RDAP), whether it is a top-20k site (Tranco), and where short links really lead.',
  'Explain', 'Combine everything into a 0–100 risk score, a verdict, highlighted evidence and next steps.',
  'ROC AUC', 'Precision', 'Recall', 'F1', 'False-positive rate', 'Miss rate (FNR)', 'Accuracy',
  'Default', 'Max 5% false alarms', 'Max 1% false alarms',
  'email', 'message', 'UPI request', 'link',
  'Scanned', 'Content', 'Website', 'Short link leads to', 'Domain registered', 'UPI payee', 'Payee name shown',
  'Amount requested', 'Links in message', 'UPI IDs in message', 'Phone numbers in message',
  'Stable', 'Moderate shift', 'Significant shift', 'Not enough data yet', 'No baseline', 'Account', 'Guest',
]
INDIRECT.forEach(k => keys.add(k))

const ph = (s) => [...s.matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join(',')
let bad = 0
for (const lang of ['hi', 'te']) {
  for (const k of keys) {
    const v = UI[lang][k]
    if (!v) { console.log(`${lang} missing: ${k}`); bad++ } else if (ph(v) !== ph(k)) { console.log(`${lang} placeholders differ: ${k}`); bad++ }
  }
  for (const k of Object.keys(UI[lang])) if (!keys.has(k)) console.log(`${lang} unused: ${k}`)
}
if (process.argv.includes('--list')) console.log(JSON.stringify([...keys].sort(), null, 1))
console.log(`${keys.size} strings, ${bad} problems`)
process.exit(bad ? 1 : 0)
