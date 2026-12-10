// Shows a full-width warning banner on pages PhishLens rates as risky.
(() => {
  const ID = 'phishlens-warning-banner'

  function show(result) {
    if (document.getElementById(ID)) return
    const host = document.createElement('div')
    host.id = ID
    // Shadow DOM so the page's CSS can't hide or restyle the warning
    const root = host.attachShadow({ mode: 'closed' })
    const high = result.verdict === 'High Risk'
    const reasons = result.evidence.filter((e) => e.weight > 0).slice(0, 3)
    root.innerHTML = `
      <style>
        .wrap{position:fixed;inset:0 0 auto 0;z-index:2147483647;font:15px/1.45 system-ui,Segoe UI,sans-serif;
          background:${high ? '#b91c1c' : '#b45309'};color:#fff;box-shadow:0 6px 24px rgba(0,0,0,.35);padding:16px 20px}
        .row{display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start;max-width:1100px;margin:0 auto} .row>div:nth-child(2){flex:1 1 320px}
        .score{font-size:34px;font-weight:800;line-height:1}
        h2{margin:0 0 4px;font-size:18px} ul{margin:6px 0 0;padding-left:18px} li{margin:2px 0}
        .btns{display:flex;gap:8px;margin-left:auto;flex-shrink:0}
        button{font:inherit;border:0;border-radius:10px;padding:8px 14px;cursor:pointer;font-weight:600}
        .back{background:#fff;color:#b91c1c} .stay{background:transparent;color:#fff;border:1px solid rgba(255,255,255,.6)}
      </style>
      <div class="wrap" role="alert"><div class="row">
        <div class="score">⛔ ${result.risk_score}</div>
        <div>
          <h2>PhishLens: this page looks like a ${high ? 'scam / phishing site' : 'suspicious site'}</h2>
          <div>Do not enter passwords, OTPs, card or UPI details here.</div>
          <ul></ul>
        </div>
        <div class="btns"><button class="back">Take me back</button><button class="stay">I understand, continue</button></div>
      </div></div>`
    const ul = root.querySelector('ul')
    for (const r of reasons) {
      const li = document.createElement('li')
      li.textContent = `${r.label}: ${r.detail}` // textContent: page data never becomes HTML
      ul.appendChild(li)
    }
    root.querySelector('.back').onclick = () => (history.length > 1 ? history.back() : (location.href = 'about:blank'))
    root.querySelector('.stay').onclick = () => host.remove()
    document.documentElement.appendChild(host)
  }

  chrome.runtime.onMessage.addListener((msg) => {
    if (msg.type === 'phishlens-warn') show(msg.result)
  })
  chrome.runtime.sendMessage({ type: 'phishlens-ready' }).then((r) => r?.result && show(r.result)).catch(() => {})
})()
