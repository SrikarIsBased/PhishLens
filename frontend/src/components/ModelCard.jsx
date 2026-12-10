import { useEffect, useState } from 'react'
import { getModel } from '../api'

const pct = (x) => `${(x * 100).toFixed(1)}%`

export default function ModelCard() {
  const [m, setM] = useState(null)
  useEffect(() => { getModel().then(setM).catch(() => setM(null)) }, [])

  return (
    <div className="card mt-8 grid gap-6 p-6 lg:grid-cols-2">
      <div>
        <h3 className="text-xl font-bold">The detection pipeline</h3>
        <ol className="mt-4 space-y-3 text-sm">
          {[
            ['Extract', 'Pull out links, UPI IDs, phone numbers and amounts from the text or QR.'],
            ['Rules', 'Check 30+ scam patterns: OTP/PIN requests, urgency, fake KYC, look-alike bank domains, IP links, shorteners, APK downloads, pay-to-receive UPI.'],
            ['ML model', 'Score each link with a character n-gram classifier trained on the public PhiUSIIL dataset.'],
            ['Explain', 'Combine both into a 0–100 risk score, a verdict, highlighted evidence and next steps.'],
          ].map(([t, d], i) => (
            <li key={t} className="flex gap-3">
              <span className="grid h-7 w-7 shrink-0 place-items-center rounded-full bg-indigo-600 text-xs font-bold text-white">{i + 1}</span>
              <div><b>{t}.</b> <span className="text-slate-600 dark:text-slate-400">{d}</span></div>
            </li>
          ))}
        </ol>
      </div>
      <div>
        <h3 className="text-xl font-bold">URL model, held-out test results</h3>
        {m && m.accuracy ? (
          <>
            <div className="mt-4 grid grid-cols-3 gap-3">
              {[['Accuracy', m.accuracy], ['Precision', m.precision], ['Recall', m.recall], ['F1', m.f1], ['ROC AUC', m.roc_auc]].map(([k, v]) => (
                <div key={k} className="rounded-xl bg-slate-100 p-3 text-center dark:bg-slate-800/60">
                  <div className="text-xl font-bold tabular-nums">{pct(v)}</div>
                  <div className="text-xs text-slate-500">{k}</div>
                </div>
              ))}
              <div className="rounded-xl bg-slate-100 p-3 text-center dark:bg-slate-800/60">
                <div className="text-xl font-bold tabular-nums">{m.n_test.toLocaleString()}</div>
                <div className="text-xs text-slate-500">test URLs</div>
              </div>
            </div>
            <p className="mt-3 text-xs text-slate-500">
              {m.model}. Trained on {m.n_train.toLocaleString()} URLs, evaluated on a {m.test_split}. Dataset: {m.dataset}.
              False positives: {m.confusion_matrix.fp.toLocaleString()}, missed phishing: {m.confusion_matrix.fn.toLocaleString()}.
              Real-world accuracy will be lower than these benchmark numbers, which is why rules and ML are combined.
            </p>
          </>
        ) : <p className="mt-4 text-sm text-slate-500">Model metrics appear here once the backend is running with a trained model.</p>}
      </div>
    </div>
  )
}
