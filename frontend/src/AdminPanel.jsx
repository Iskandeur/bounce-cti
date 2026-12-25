import React, { useEffect, useMemo, useState } from 'react'
import Icon from './components/Icon.jsx'
import { pressable } from './lib/pressable.js'

const MODEL_LABELS = {
  sonnet: 'Sonnet 5.6 (current)',
  opus: 'Opus 5.6 (current)',
  haiku: 'Haiku 5.5 (current)',
  fable: 'Fable 5.2 (current)',
  'opus-5.6': 'Opus 5.6 (pinned)',
  'sonnet-5.6': 'Sonnet 5.6 (pinned)',
  'fable-5.2': 'Fable 5.2 (pinned)',
  'sonnet-5': 'Sonnet 5 (older)',
  'opus-5': 'Opus 5 (older)',
  'fable-5': 'Fable 5 (older)',
  'opus-4.8': 'Opus 4.8 (older)',
  'opus-4.7': 'Opus 4.7 (older)',
}

function fmtDate(ts) {
  if (!ts) return '—'
  try { return new Date(ts * 1000).toLocaleString() } catch { return '—' }
}

function fmtRelative(ts) {
  if (!ts) return '—'
  const delta = Date.now() / 1000 - ts
  if (delta < 60) return 'just now'
  if (delta < 3600) return `${Math.floor(delta / 60)}m ago`
  if (delta < 86400) return `${Math.floor(delta / 3600)}h ago`
  if (delta < 30 * 86400) return `${Math.floor(delta / 86400)}d ago`
  return new Date(ts * 1000).toLocaleDateString()
}

export default function AdminPanel({ onClose, selfId, onImpersonate }) {
  const [data, setData] = useState(null)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [newPin, setNewPin] = useState(null)           // { pin, id }
  const [draftModels, setDraftModels] = useState([])   // for create form
  const [draftLabel, setDraftLabel] = useState('')
  const [expandedId, setExpandedId] = useState(null)
  const [query, setQuery] = useState('')

  const load = async () => {
    setErr('')
    try {
      const r = await fetch('/api/admin/users', { credentials: 'same-origin' })
      if (!r.ok) { setErr('Failed to load'); return }
      setData(await r.json())
    } catch { setErr('Network error') }
  }
  useEffect(() => { load() }, [])

  const allModels = data?.all_models || []
  const users = data?.users || []

  // Aggregate stats summary across all users
  const summary = useMemo(() => {
    let total = 0, running = 0, done = 0, err2 = 0, toolCalls = 0
    users.forEach(u => {
      const s = u.stats || {}
      total += s.total || 0
      running += s.running || 0
      done += s.done || 0
      err2 += s.error || 0
      toolCalls += s.tool_calls || 0
    })
    return { users: users.length, total, running, done, err2, toolCalls }
  }, [users])

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    if (!q) return users
    return users.filter(u => {
      if (String(u.id).includes(q)) return true
      if ((u.label || '').toLowerCase().includes(q)) return true
      if ((u.investigations || []).some(i =>
          (i.seed_value || '').toLowerCase().includes(q))) return true
      return false
    })
  }, [users, query])

  const createUser = async () => {
    setBusy(true); setErr('')
    try {
      const r = await fetch('/api/admin/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify({
          allowed_models: draftModels.length ? draftModels : null,
          label: draftLabel.trim() || null,
        }),
      })
      const d = await r.json()
      if (!r.ok) { setErr(d.detail || 'Failed'); setBusy(false); return }
      setNewPin(d)
      setDraftModels([])
      setDraftLabel('')
      await load()
    } catch { setErr('Network error') }
    setBusy(false)
  }

  const deleteUser = async (id) => {
    if (!confirm(`Delete user #${id} and ALL their investigations? This cannot be undone.`)) return
    setBusy(true)
    try {
      const r = await fetch(`/api/admin/users/${id}`, { method: 'DELETE', credentials: 'same-origin' })
      if (!r.ok) { const d = await r.json().catch(() => ({})); setErr(d.detail || 'Failed to delete') }
      await load()
    } catch { setErr('Network error') }
    setBusy(false)
  }

  const patchUser = async (id, body) => {
    setBusy(true); setErr('')
    try {
      const r = await fetch(`/api/admin/users/${id}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        body: JSON.stringify(body),
      })
      if (!r.ok) { const d = await r.json().catch(() => ({})); setErr(d.detail || 'Failed to update') }
      await load()
    } catch { setErr('Network error') }
    setBusy(false)
  }

  const updateModels = (id, models) => patchUser(id, { allowed_models: models.length ? models : null })
  const updateLabel  = (id, label)  => patchUser(id, { label: label || '' })

  const impersonate = async (id) => {
    if (!confirm(`Switch to user #${id}'s session? You will be logged in as them.`)) return
    setBusy(true)
    try {
      const r = await fetch(`/api/admin/impersonate/${id}`, {
        method: 'POST', credentials: 'same-origin',
      })
      if (!r.ok) { const d = await r.json().catch(() => ({})); setErr(d.detail || 'Failed'); setBusy(false); return }
      // Reload the page to pick up the new session
      if (onImpersonate) onImpersonate()
      else window.location.reload()
    } catch { setErr('Network error') }
    setBusy(false)
  }

  return (
    <div className="admin-overlay" onClick={onClose}>
      <div className="admin-modal" onClick={e => e.stopPropagation()}>
        <div className="admin-header">
          <h2>Admin · Users</h2>
          <button className="admin-close" onClick={onClose} aria-label="Close" title="Close"><Icon name="close" solo /></button>
        </div>

        {err && <div className="auth-error" style={{ margin: '0 0 12px' }}>{err}</div>}

        {/* Summary */}
        <div className="admin-summary">
          <div className="admin-summary-item"><span className="num">{summary.users}</span><span>users</span></div>
          <div className="admin-summary-item"><span className="num">{summary.total}</span><span>investigations</span></div>
          <div className="admin-summary-item"><span className="num" style={{color:'#e3b341'}}>{summary.running}</span><span>running</span></div>
          <div className="admin-summary-item"><span className="num" style={{color:'#56d364'}}>{summary.done}</span><span>done</span></div>
          <div className="admin-summary-item"><span className="num" style={{color:'#f85149'}}>{summary.err2}</span><span>errors</span></div>
          <div className="admin-summary-item"><span className="num">{summary.toolCalls}</span><span>tool calls</span></div>
        </div>

        {/* Create user */}
        <div className="admin-section">
          <div className="admin-section-title">Create a new user</div>
          {newPin ? (
            <div className="admin-new-pin">
              <div className="admin-new-pin-label">PIN for user #{newPin.id} — copy it now:</div>
              <div className="pin-reveal">{newPin.pin}</div>
              <button className="auth-btn" onClick={() => setNewPin(null)}>Dismiss</button>
            </div>
          ) : (
            <div className="admin-create">
              <div className="admin-model-label">Label (optional, for your own reference):</div>
              <input
                className="admin-label-input"
                type="text"
                maxLength={40}
                placeholder="e.g. &quot;Alice — SOC analyst&quot;"
                value={draftLabel}
                onChange={e => setDraftLabel(e.target.value)}
              />
              <div className="admin-model-label">Allowed models (leave all unchecked for no restriction):</div>
              <div className="admin-model-grid">
                {allModels.map(m => (
                  <label key={m} className="admin-checkbox">
                    <input
                      type="checkbox"
                      checked={draftModels.includes(m)}
                      onChange={e => setDraftModels(prev =>
                        e.target.checked ? [...prev, m] : prev.filter(x => x !== m)
                      )}
                    />
                    <span>{MODEL_LABELS[m] || m}</span>
                  </label>
                ))}
              </div>
              <button className="auth-btn btn-primary" disabled={busy} onClick={createUser}><Icon name="plus" />Create user & generate PIN</button>
            </div>
          )}
        </div>

        {/* Lessons-learned ledger — agent retrospectives from past runs */}
        <LessonsLearnedSection />

        {/* Users list */}
        <div className="admin-section">
          <div className="admin-section-title">
            Users ({filtered.length}{filtered.length !== users.length ? ` / ${users.length}` : ''})
          </div>
          <input
            className="admin-search"
            type="text"
            placeholder="Search by id, label, or IOC…"
            value={query}
            onChange={e => setQuery(e.target.value)}
          />
          <div className="admin-users">
            {filtered.map(u => (
              <UserRow
                key={u.id}
                user={u}
                selfId={selfId}
                allModels={allModels}
                expanded={expandedId === u.id}
                onToggle={() => setExpandedId(expandedId === u.id ? null : u.id)}
                onDelete={() => deleteUser(u.id)}
                onImpersonate={() => impersonate(u.id)}
                onSaveModels={(models) => updateModels(u.id, models)}
                onSaveLabel={(label) => updateLabel(u.id, label)}
                busy={busy}
              />
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}

function UserRow({ user, selfId, allModels, expanded, onToggle, onDelete, onImpersonate, onSaveModels, onSaveLabel, busy }) {
  const [models, setModels] = useState(user.allowed_models || [])
  const [labelDraft, setLabelDraft] = useState(user.label || '')
  useEffect(() => { setModels(user.allowed_models || []) }, [user.allowed_models])
  useEffect(() => { setLabelDraft(user.label || '') }, [user.label])
  const s = user.stats || {}
  const modelsDirty = JSON.stringify((user.allowed_models || []).slice().sort()) !==
                     JSON.stringify(models.slice().sort())
  const labelDirty = (user.label || '') !== labelDraft

  return (
    <div className={`admin-user ${expanded ? 'expanded' : ''}`}>
      <div className="admin-user-row" aria-expanded={expanded} {...pressable(onToggle)}>
        <div className="admin-user-main">
          <span className="admin-user-id">#{user.id}</span>
          {user.label && <span className="admin-user-label">{user.label}</span>}
          {user.is_admin && <span className="admin-badge admin-badge-admin">ADMIN</span>}
          {user.id === selfId && <span className="admin-badge admin-badge-self">you</span>}
          <span className="admin-user-date" title={`created ${fmtDate(user.created_at)}`}>
            last inv {fmtRelative(user.last_active)}
          </span>
        </div>
        <div className="admin-user-stats">
          <span title="investigations">{s.total || 0} inv</span>
          <span title="tool calls">{s.tool_calls || 0} tools</span>
          {s.running ? <span className="admin-pill admin-pill-run">{s.running} running</span> : null}
          {s.error ? <span className="admin-pill admin-pill-err">{s.error} err</span> : null}
          <span className="admin-caret">{expanded ? '▾' : '▸'}</span>
        </div>
      </div>

      {expanded && (
        <div className="admin-user-body">
          {/* Label editor */}
          <div className="admin-subsection">
            <div className="admin-model-label">Label (admin-only, for your reference):</div>
            <input
              className="admin-label-input"
              type="text"
              maxLength={40}
              placeholder="(no label)"
              value={labelDraft}
              onChange={e => setLabelDraft(e.target.value)}
            />
            <button
              className="auth-btn btn-lead"
              disabled={busy || !labelDirty}
              onClick={() => onSaveLabel(labelDraft.trim())}
              style={{ marginTop: 4 }}
            >
              Save label
            </button>
          </div>

          {/* Allowed models editor */}
          {!user.is_admin && (
            <div className="admin-subsection">
              <div className="admin-model-label">Allowed models (unchecked = no restriction):</div>
              <div className="admin-model-grid">
                {allModels.map(m => (
                  <label key={m} className="admin-checkbox">
                    <input
                      type="checkbox"
                      checked={models.includes(m)}
                      onChange={e => setModels(prev =>
                        e.target.checked ? [...prev, m] : prev.filter(x => x !== m)
                      )}
                    />
                    <span>{MODEL_LABELS[m] || m}</span>
                  </label>
                ))}
              </div>
              <button
                className="auth-btn btn-lead"
                disabled={busy || !modelsDirty}
                onClick={() => onSaveModels(models)}
              >
                Save access
              </button>
            </div>
          )}

          {/* Top tools */}
          {user.top_tools?.length > 0 && (
            <div className="admin-subsection">
              <div className="admin-model-label">Top tools used:</div>
              <div className="admin-tools">
                {user.top_tools.map(([n, c]) => (
                  <span key={n} className="admin-tool-pill">{n} <b>{c}</b></span>
                ))}
              </div>
            </div>
          )}

          {/* Investigations */}
          <div className="admin-subsection">
            <div className="admin-model-label">Investigations ({user.investigations?.length || 0}):</div>
            <div className="admin-inv-list">
              {(user.investigations || []).slice(0, 20).map(inv => (
                <div key={inv.id} className="admin-inv-row">
                  <span className={`admin-pill admin-pill-${inv.status === 'done' ? 'ok' : inv.status === 'running' ? 'run' : 'err'}`}>
                    {inv.status}
                  </span>
                  <span className="admin-inv-seed">{inv.seed_type}: {inv.seed_value}</span>
                  <span className="admin-inv-date">{fmtDate(inv.created_at)}</span>
                </div>
              ))}
              {(user.investigations?.length || 0) > 20 && (
                <div className="admin-inv-more">… and {user.investigations.length - 20} more</div>
              )}
            </div>
          </div>

          {/* Impersonate */}
          {user.id !== selfId && (
            <div className="admin-subsection">
              <button className="auth-btn" disabled={busy} onClick={onImpersonate}>
                Log in as this user
              </button>
            </div>
          )}

          {/* Delete */}
          {user.id !== selfId && !user.is_admin && (
            <div className="admin-subsection admin-danger">
              <button className="auth-btn btn-danger" disabled={busy} onClick={onDelete}>
                <Icon name="trash" />Delete user and all their data
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  )
}


// ── LessonsLearnedSection ─────────────────────────────────────────────────
// The agent emits a lessons_learned report node at the end of each
// investigation. The backend appends it to data/lessons_learned.jsonl and
// exposes the last N entries via /api/admin/lessons_learned. This section
// renders the feed so the operator can spot recurring blockers and
// improvement suggestions across investigations.
function LessonsLearnedSection() {
  const [entries, setEntries] = useState(null)
  const [total, setTotal] = useState(0)
  const [err, setErr] = useState('')
  const [open, setOpen] = useState(false)

  const load = async () => {
    setErr('')
    try {
      const r = await fetch('/api/admin/lessons_learned?limit=200',
                            { credentials: 'same-origin' })
      if (!r.ok) { setErr(`HTTP ${r.status}`); return }
      const d = await r.json()
      setEntries(d.entries || [])
      setTotal(d.total || 0)
    } catch (e) {
      setErr(String(e.message || e))
    }
  }

  useEffect(() => { if (open && entries === null) load() }, [open])

  return (
    <div className="admin-section">
      <div className="admin-section-title" style={{ cursor: 'pointer' }}
           aria-expanded={open} {...pressable(() => setOpen(o => !o))}>
        {open ? '▾' : '▸'} Lessons learned (agent feedback)
        {entries !== null && <span style={{ opacity: 0.6, marginLeft: 6, fontWeight: 400 }}>· {total} total</span>}
      </div>
      {open && (
        <div className="lessons-pane">
          {err && <div className="auth-error">{err}</div>}
          {entries === null && !err && <div style={{ opacity: 0.6 }}>Loading…</div>}
          {entries && entries.length === 0 && (
            <div style={{ opacity: 0.6 }}>
              No retrospectives yet — they're written automatically at the end of each investigation.
            </div>
          )}
          {entries && entries.map((e, i) => (
            <LessonsEntry key={i} entry={e} />
          ))}
          {entries && (
            <button className="auth-btn" style={{ marginTop: 6 }}
                    onClick={load}>Refresh</button>
          )}
        </div>
      )}
    </div>
  )
}


function LessonsEntry({ entry }) {
  const [expanded, setExpanded] = useState(false)
  const summary = [
    entry.blockers?.length && `${entry.blockers.length} blocker${entry.blockers.length > 1 ? 's' : ''}`,
    entry.suggestions?.length && `${entry.suggestions.length} suggestion${entry.suggestions.length > 1 ? 's' : ''}`,
    entry.missing_capabilities?.length && `${entry.missing_capabilities.length} missing cap${entry.missing_capabilities.length > 1 ? 's' : ''}`,
  ].filter(Boolean).join(' · ') || 'no items'
  return (
    <div className="lessons-entry">
      <div className="lessons-header" aria-expanded={expanded} {...pressable(() => setExpanded(x => !x))}>
        <span className="lessons-seed">
          <span className="lessons-type">{entry.seed_type}</span>{' '}
          <span className="lessons-value">{entry.seed_value}</span>
        </span>
        <span className="lessons-meta">
          {entry.node_count}n / {entry.edge_count}e · {fmtRelative(entry.ts)} · {summary}
        </span>
      </div>
      {expanded && (
        <div className="lessons-body">
          {entry.self_critique && (
            <div className="lessons-block">
              <div className="lessons-block-title">Self-critique</div>
              <div className="lessons-text">{entry.self_critique}</div>
            </div>
          )}
          {['blockers', 'missing_capabilities', 'suggestions', 'noteworthy'].map(k => (
            (entry[k] && entry[k].length > 0) && (
              <div key={k} className="lessons-block">
                <div className="lessons-block-title">{k.replace('_', ' ')}</div>
                <ul className="lessons-list">
                  {entry[k].map((item, j) => <li key={j}>{item}</li>)}
                </ul>
              </div>
            )
          ))}
        </div>
      )}
    </div>
  )
}
