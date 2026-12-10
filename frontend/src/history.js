// Scan history kept only in this browser (localStorage). Nothing is sent anywhere.
const KEY = 'pl-history'
const MAX = 20

export function loadHistory() {
  try { return JSON.parse(localStorage.getItem(KEY)) || [] } catch { return [] }
}

export function addToHistory(result) {
  const entry = { id: Date.now(), at: new Date().toISOString(), result }
  const list = [entry, ...loadHistory()].slice(0, MAX)
  try { localStorage.setItem(KEY, JSON.stringify(list)) } catch { /* storage full: ignore */ }
  return list
}

export function clearHistory() {
  localStorage.removeItem(KEY)
  return []
}
