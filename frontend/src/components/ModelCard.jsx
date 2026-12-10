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
            ['ML model', 'Score each website name with an ensemble (character n-grams + 15 lexical features) trained on 219k sites from the public PhiUSIIL dataset.'],
            ['Live checks', 'Look up when the domain was registered (RDAP), whether it is a top-20k site (Tranco), and where short links really lead.'],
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
            <div className="mt-4 grid grid-cols-3 gap-3 sm:grid-cols-4">
              {[['ROC AUC', m.roc_auc], ['Precision', m.precision], ['Recall', m.recall], ['F1', m.f1],
                ['False-positive rate', m.fpr], ['Miss rate (FNR)', m.fnr], ['Accuracy', m.accuracy]]
                .filter(([, v]) => v !== undefined).map(([k, v]) => (
                  <div key={k} className="rounded-xl bg-slate-100 p-3 text-center dark:bg-slate-800/60">
                    <div className="text-xl font-bold tabular-nums">{pct(v)}</div>
                    <div className="text-xs text-slate-500">{k}</div>
                  </div>
                ))}
              <div className="rounded-xl bg-slate-100 p-3 text-center dark:bg-slate-800/60">
                <div className="text-xl font-bold tabular-nums">{m.n_test.toLocaleString()}</div>
                <div className="text-xs text-slate-500">test sites</div>
              </div>
            </div>
            <p className="mt-3 text-xs text-slate-500">
              <b>{m.version || 'v1'}</b>: {m.model}{m.calibration && <>, {m.calibration.method} calibration (Brier {m.brier}, ECE {m.ece})</>}, scoring the {m.input || 'URL'}.
              Trained on {m.n_train.toLocaleString()} sites; {m.test_split}. Dataset: {m.dataset}.
              At a 0.5 threshold: {m.confusion_matrix.fp.toLocaleString()} false alarms, {m.confusion_matrix.fn.toLocaleString()} missed phishing.
            </p>
            {m.operating_points && (
              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-500"><tr><th className="py-1 pr-2 font-medium">Operating point (picked on validation)</th><th className="px-2 font-medium">Threshold</th><th className="px-2 font-medium">Precision</th><th className="px-2 font-medium">Recall</th><th className="px-2 font-medium">FPR</th></tr></thead>
                  <tbody>
                    {Object.entries(m.operating_points).map(([k, o]) => (
                      <tr key={k} className="border-t border-slate-200 dark:border-slate-800">
                        <td className="py-1.5 pr-2">{{ 'default_0.5': 'Default', fpr_5pct: 'Max 5% false alarms', fpr_1pct: 'Max 1% false alarms' }[k] || k}</td>
                        <td className="px-2 tabular-nums">{o.threshold.toFixed(2)}</td>
                        <td className="px-2 tabular-nums">{pct(o.precision)}</td>
                        <td className="px-2 tabular-nums">{pct(o.recall)}</td>
                        <td className="px-2 tabular-nums">{pct(o.fpr)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {m.external && (
              <ul className="mt-4 space-y-1 text-xs text-slate-600 dark:text-slate-400">
                {m.external.popular_sites && <li>• Outside the dataset, on {m.external.popular_sites.n.toLocaleString()} popular sites (Tranco): <b>{pct(m.external.popular_sites['fpr_at_0.5'])}</b> wrongly flagged at 0.5.</li>}
                {m.external.fresh_phishing?.n && <li>• On {m.external.fresh_phishing.n} fresh phishing hosts ({m.external.fresh_phishing.source.split('snapshot ')[1]?.split(' ')[0]}): <b>{pct(m.external.fresh_phishing['detection_rate_at_0.5'])}</b> caught by the name alone. Blocklists and rules cover the rest.</li>}
              </ul>
            )}
            <p className="mt-3 text-xs text-slate-500">
              Real-world accuracy will be lower than benchmark numbers, which is why the model is only one weighted signal next to the rules, threat intelligence, domain age and popularity checks.
            </p>
            {m.comparison && (
              <div className="mt-4 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-500">
                    <tr><th className="py-1 pr-2 font-medium">Model compared</th><th className="px-2 font-medium">Val AUC</th><th className="px-2 font-medium">Test AUC</th><th className="px-2 font-medium">Test F1</th></tr>
                  </thead>
                  <tbody>
                    {m.comparison.map((c) => (
                      <tr key={c.model} className={`border-t border-slate-200 dark:border-slate-800 ${c.model === m.model ? 'font-semibold text-indigo-600 dark:text-indigo-400' : ''}`}>
                        <td className="py-1.5 pr-2">{c.model === m.model ? '★ ' : ''}{c.model}</td>
                        <td className="px-2 tabular-nums">{c.validation.roc_auc.toFixed(3)}</td>
                        <td className="px-2 tabular-nums">{c.test.roc_auc.toFixed(3)}</td>
                        <td className="px-2 tabular-nums">{c.test.f1.toFixed(3)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        ) : <p className="mt-4 text-sm text-slate-500">Model metrics appear here once the backend is running with a trained model.</p>}
      </div>
    </div>
  )
}
