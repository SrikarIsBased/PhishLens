const COLORS = { 'High Risk': '#dc2626', Suspicious: '#d97706', 'Low Risk': '#059669', Inconclusive: '#64748b' }
const APP = 'http://localhost:5173'

function el(tag, attrs = {}, text) {
  const e = document.createElement(tag)
  Object.assign(e, attrs)
  if (text !== undefined) e.textContent = text
  return e
}

async function main() {
  const main = document.getElementById('main')
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  if (!tab?.url || !/^https?:/.test(tab.url)) {
    main.replaceChildren(el('p', { className: 'muted' }, 'Open a website to check it.'))
    return
  }
  const result = await chrome.runtime.sendMessage({ type: 'phishlens-scan-tab', tabId: tab.id, url: tab.url })
  main.replaceChildren()
  if (!result || result.error) {
    main.append(
      el('p', {}, 'Could not reach the PhishLens API.'),
      el('p', { className: 'muted' }, 'Start the backend (uvicorn app.main:app --port 8000) or set the API address in Options.'),
    )
  } else {
    const v = el('div', { className: 'verdict' })
    v.append(el('div', { className: 'score' }, String(result.risk_score)))
    const right = el('div')
    const badge = el('span', { className: 'badge' }, result.verdict)
    badge.style.background = COLORS[result.verdict] || '#64748b'
    right.append(badge, el('div', { className: 'host' }, result.details?.host || tab.url))
    v.append(right)
    main.append(v)
    const ul = el('ul')
    result.evidence.filter((e) => e.weight !== 0).slice(0, 4).forEach((e) =>
      ul.append(el('li', {}, `${e.weight > 0 ? '⚠️' : '✅'} ${e.label}`)))
    if (ul.children.length) main.append(ul)
    main.append(el('a', { className: 'btn', href: `${APP}/?url=${encodeURIComponent(tab.url)}`, target: '_blank' }, 'Full explanation'))
  }
  const foot = el('div', { className: 'foot' })
  foot.append(el('span', { className: 'muted' }, 'Lost money? Call 1930'), el('a', { href: 'options.html', target: '_blank' }, 'Options'))
  main.append(foot)
}

main()
