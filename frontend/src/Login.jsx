import React, { useState } from 'react'
import BusyLabel from './components/BusyLabel.jsx'
import { busyProps } from './lib/pressable.js'

// 6 digits, or the admin's long code. Same rule as is_long_code in backend/auth.py.
const isCode = (c) => /^\d{6}$/.test(c) || (/^[!-~]{12,128}$/.test(c) && /[A-Za-z]/.test(c))

export default function Login({ onAuth }) {
  const [pin, setPin] = useState('')
  const [longCode, setLongCode] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const login = async () => {
    if (!isCode(pin)) return
    setError('')
    setBusy(true)
    let r
    try {
      r = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin }),
      })
    } catch (e) {
      setBusy(false)
      setError('Network error.')
      return
    }
    setBusy(false)
    if (r.status === 429) { setError('Too many attempts. Try again later.'); setPin(''); return }
    if (!r.ok) { setError('Invalid PIN.'); setPin(''); return }
    onAuth()
  }

  return (
    <main className="auth-screen">
      <div className="auth-card">
        <span className="logo-mark logo-mark-auth" aria-hidden="true" />
        <h1 className="logo" aria-label="Bounce-CTI">BOUNCE<span>CTI</span></h1>
        <label className="auth-label" htmlFor="auth-pin">Sign in</label>
        <input
          id="auth-pin"
          className={`auth-pin-input${pin.length > 6 ? ' long' : ''}`}
          type="password"
          inputMode={longCode ? 'text' : 'numeric'}
          autoComplete={longCode ? 'current-password' : 'one-time-code'}
          maxLength={128}
          autoFocus
          placeholder="••••••"
          value={pin}
          onChange={e => setPin(e.target.value.replace(/\s/g, ''))}
          onKeyDown={e => e.key === 'Enter' && login()}
          disabled={busy}
        />
        <button className="auth-btn btn-primary" disabled={!busy && !isCode(pin)} {...busyProps(busy, login)}>
          <BusyLabel busy={busy} label="Signing in…">Sign in</BusyLabel>
        </button>
        {error && <div className="auth-error">{error}</div>}
        <p className="auth-warn" style={{ marginTop: 4, fontSize: 12, color: 'var(--on-dim)' }}>
          Access is invite-only. Ask an admin for a PIN.
        </p>
        {/* Only changes the phone keyboard: the field takes both kinds of code. */}
        <button className="btn-sm" type="button" aria-pressed={longCode}
                onClick={() => setLongCode(v => !v)}>
          Code with letters
        </button>
      </div>
    </main>
  )
}
