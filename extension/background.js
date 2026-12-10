// PhishLens service worker: scores every page you open via the local PhishLens API,
// shows the score on the toolbar badge, and tells the content script to warn on risky pages.
// URLs are only sent to the API address set in Options (default: this computer).

const DEFAULT_API = 'http://127.0.0.1:8000'
const cache = new Map() // url -> { at, result }
const TTL = 10 * 60 * 1000
const COLORS = { 'High Risk': '#dc2626', Suspicious: '#d97706', 'Low Risk': '#059669', Inconclusive: '#64748b' }

async function apiBase() {
  const { api } = await chrome.storage.sync.get({ api: DEFAULT_API })
  return api.replace(/\/$/, '')
}

async function scan(url) {
  const hit = cache.get(url)
  if (hit && Date.now() - hit.at < TTL) return hit.result
  const res = await fetch(`${await apiBase()}/api/scan/url`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, live: true }),
  })
  if (!res.ok) throw new Error(`API ${res.status}`)
  const result = await res.json()
  cache.set(url, { at: Date.now(), result })
  if (cache.size > 300) cache.delete(cache.keys().next().value)
  return result
}

function setBadge(tabId, result) {
  if (!result) {
    chrome.action.setBadgeText({ tabId, text: '' })
    return
  }
  chrome.action.setBadgeText({ tabId, text: String(result.risk_score) })
  chrome.action.setBadgeBackgroundColor({ tabId, color: COLORS[result.verdict] || '#64748b' })
}

async function handleTab(tabId, url) {
  if (!/^https?:/.test(url) || /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/)/.test(url)) {
    setBadge(tabId, null)
    return null
  }
  try {
    const result = await scan(url)
    setBadge(tabId, result)
    const { warnAt } = await chrome.storage.sync.get({ warnAt: 'High Risk' })
    const warn = result.verdict === 'High Risk' || (warnAt === 'Suspicious' && result.verdict === 'Suspicious')
    if (warn) chrome.tabs.sendMessage(tabId, { type: 'phishlens-warn', result }).catch(() => {})
    return result
  } catch (e) {
    chrome.action.setBadgeText({ tabId, text: '?' })
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#64748b' })
    return { error: String(e) }
  }
}

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.status === 'complete' && tab.url) handleTab(tabId, tab.url)
})

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === 'phishlens-scan-tab') {
    handleTab(msg.tabId, msg.url).then(sendResponse)
    return true // async response
  }
  if (msg.type === 'phishlens-ready' && sender.tab) {
    // content script loaded after the scan finished: re-send the warning if needed
    const hit = cache.get(sender.tab.url)
    if (hit && hit.result.verdict === 'High Risk') sendResponse({ result: hit.result })
  }
})
