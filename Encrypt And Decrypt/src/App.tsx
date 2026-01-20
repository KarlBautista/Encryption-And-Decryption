import { useMemo, useState } from 'react'

// Super simple demo:
// password + message -> Encrypt -> JSON (salt+iv+ciphertext) -> Decrypt -> message

function bytesToBase64(bytes: Uint8Array): string {
  // Convert bytes -> base64 so we can store in JSON.
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!)
  return btoa(binary)
}

function base64ToBytes(base64: string): Uint8Array<ArrayBuffer> {
  // Convert base64 -> bytes.
  const binary = atob(base64)
  const buffer = new ArrayBuffer(binary.length)
  const bytes = new Uint8Array(buffer)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

function bytesToHex(bytes: Uint8Array): string {
  // Handy for visualizing digests.
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

type EncryptedPackage = {
  // These are NOT secrets. They must be stored with the ciphertext.
  saltB64: string
  ivB64: string
  ciphertextB64: string
}

const PBKDF2_ITERATIONS = 100_000

async function deriveAesKeyFromPassword(password: string, salt: Uint8Array<ArrayBuffer>) {
  // PBKDF2 turns (password + salt) into a strong 256-bit AES key.
  const passwordBytes = new TextEncoder().encode(password)
  const keyMaterial = await crypto.subtle.importKey('raw', passwordBytes, 'PBKDF2', false, ['deriveKey'])

  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  // Allocate with ArrayBuffer so TypeScript is happy for WebCrypto BufferSource.
  const bytes = new Uint8Array(new ArrayBuffer(length))
  crypto.getRandomValues(bytes)
  return bytes
}

async function encryptWithPassword(password: string, plaintext: string): Promise<EncryptedPackage> {
  const salt = randomBytes(16)
  const iv = randomBytes(12)
  const key = await deriveAesKeyFromPassword(password, salt)

  const plaintextBytes = new TextEncoder().encode(plaintext)
  const ciphertextBuffer = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintextBytes)
  const ciphertextBytes = new Uint8Array(ciphertextBuffer)

  return { saltB64: bytesToBase64(salt), ivB64: bytesToBase64(iv), ciphertextB64: bytesToBase64(ciphertextBytes) }
}

async function decryptWithPassword(password: string, pkg: EncryptedPackage): Promise<string> {
  const salt = base64ToBytes(pkg.saltB64)
  const iv = base64ToBytes(pkg.ivB64)
  const ciphertext = base64ToBytes(pkg.ciphertextB64)

  const key = await deriveAesKeyFromPassword(password, salt)

  // Wrong password OR modified ciphertext => throws.
  const plaintextBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext)
  return new TextDecoder().decode(plaintextBuffer)
}

async function sha256(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text)
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  return bytesToHex(new Uint8Array(digest))
}

async function hmacSha256Sign(keyText: string, message: string): Promise<string> {
  const keyBytes = new TextEncoder().encode(keyText)
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  )

  const msgBytes = new TextEncoder().encode(message)
  const sig = await crypto.subtle.sign('HMAC', key, msgBytes)
  return bytesToBase64(new Uint8Array(sig))
}

async function hmacSha256Verify(keyText: string, message: string, signatureB64: string): Promise<boolean> {
  const keyBytes = new TextEncoder().encode(keyText)
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  )

  const msgBytes = new TextEncoder().encode(message)
  const sigBytes = base64ToBytes(signatureB64)
  return crypto.subtle.verify('HMAC', key, sigBytes, msgBytes)
}

// ------------------------------
// UI (try it end-to-end)
// ------------------------------

function App() {
  type Method = 'password-aesgcm' | 'sha256-hash' | 'hmac-sha256'

  const [method, setMethod] = useState<Method>('password-aesgcm')
  const [password, setPassword] = useState('')
  const [plaintext, setPlaintext] = useState('Hello from Web Crypto!')
  const [encryptedJson, setEncryptedJson] = useState('')
  const [decryptedText, setDecryptedText] = useState('')
  const [hashHex, setHashHex] = useState('')
  const [hmacB64, setHmacB64] = useState('')
  const [hmacVerified, setHmacVerified] = useState<boolean | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState<'encrypt' | 'decrypt' | 'hash' | 'sign' | 'verify' | null>(null)

  const canEncrypt = useMemo(
    () => method === 'password-aesgcm' && password.trim().length > 0 && plaintext.length > 0 && busy === null,
    [method, password, plaintext, busy],
  )
  const canDecrypt = useMemo(
    () => method === 'password-aesgcm' && password.trim().length > 0 && encryptedJson.trim().length > 0 && busy === null,
    [method, password, encryptedJson, busy],
  )
  const canHash = useMemo(() => method === 'sha256-hash' && plaintext.length > 0 && busy === null, [method, plaintext, busy])
  const canSign = useMemo(
    () => method === 'hmac-sha256' && password.trim().length > 0 && plaintext.length > 0 && busy === null,
    [method, password, plaintext, busy],
  )
  const canVerify = useMemo(
    () => method === 'hmac-sha256' && password.trim().length > 0 && plaintext.length > 0 && hmacB64.trim().length > 0 && busy === null,
    [method, password, plaintext, hmacB64, busy],
  )

  function resetOutputs() {
    setError(null)
    setDecryptedText('')
    setHashHex('')
    setHmacB64('')
    setHmacVerified(null)
    setEncryptedJson('')
  }

  async function handleEncrypt() {
    setError(null)
    setDecryptedText('')

    try {
      setBusy('encrypt')
      const pkg = await encryptWithPassword(password, plaintext)
      setEncryptedJson(JSON.stringify(pkg, null, 2))
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Encryption failed')
    } finally {
      setBusy(null)
    }
  }

  async function handleDecrypt() {
    setError(null)
    setDecryptedText('')

    try {
      setBusy('decrypt')

      const parsed = JSON.parse(encryptedJson) as EncryptedPackage
      const plain = await decryptWithPassword(password, parsed)
      setDecryptedText(plain)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Decryption failed')
    } finally {
      setBusy(null)
    }
  }

  async function handleHash() {
    setError(null)
    setHashHex('')
    try {
      setBusy('hash')
      const digest = await sha256(plaintext)
      setHashHex(digest)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Hash failed')
    } finally {
      setBusy(null)
    }
  }

  async function handleHmacSign() {
    setError(null)
    setHmacVerified(null)

    try {
      setBusy('sign')
      const sig = await hmacSha256Sign(password, plaintext)
      setHmacB64(sig)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Sign failed')
    } finally {
      setBusy(null)
    }
  }

  async function handleHmacVerify() {
    setError(null)
    setHmacVerified(null)

    try {
      setBusy('verify')
      const ok = await hmacSha256Verify(password, plaintext, hmacB64)
      setHmacVerified(ok)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Verify failed')
    } finally {
      setBusy(null)
    }
  }

  const processSteps = useMemo(() => {
    if (method === 'password-aesgcm') {
      return [
        'Generate random salt',
        'Derive AES key from password (PBKDF2 + salt)',
        'Generate random IV (nonce)',
        'Encrypt plaintext with AES-GCM (outputs ciphertext)',
        'Store/transfer: salt + iv + ciphertext (base64)',
        'Decrypt: re-derive key from password + same salt, then AES-GCM decrypt',
      ]
    }

    if (method === 'sha256-hash') {
      return ['Encode text to bytes', 'Compute SHA-256 digest (one-way)', 'Show digest in hex']
    }

    return [
      'Import password as an HMAC key (symmetric)',
      'Sign message with HMAC-SHA256 (outputs signature)',
      'Verify signature with same key + same message (true/false)',
    ]
  }, [method])

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
      <div className="w-full max-w-3xl rounded-2xl border border-slate-800 bg-slate-900/50 p-6 shadow-xl">
        <h1 className="text-2xl font-semibold tracking-tight">Crypto Playground</h1>
        <p className="mt-1 text-sm text-slate-400">Pick a method, then run the process.</p>

        <div className="mt-6 grid gap-4">
          <div className="grid gap-2">
            <label className="text-sm font-medium text-slate-200" htmlFor="method">
              Method
            </label>
            <select
              id="method"
              value={method}
              onChange={(e) => {
                setMethod(e.target.value as Method)
                resetOutputs()
              }}
              className="rounded-xl border border-slate-700 bg-slate-950/60 px-4 py-3 text-slate-100 outline-none focus:border-slate-500"
            >
              <option value="password-aesgcm">Password Encrypt/Decrypt (PBKDF2 + AES-GCM)</option>
              <option value="sha256-hash">Hash (SHA-256)</option>
              <option value="hmac-sha256">HMAC Sign/Verify (HMAC-SHA256)</option>
            </select>
          </div>

          <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-4">
            <div className="text-sm font-medium text-slate-200">Process</div>
            <ol className="mt-2 list-decimal pl-5 text-sm text-slate-300 space-y-1">
              {processSteps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          </div>

          <div className="grid gap-2">
            <label className="text-sm font-medium text-slate-200" htmlFor="password">
              {method === 'sha256-hash' ? 'Key (not needed for SHA-256)' : 'Password / Key'}
            </label>
            <input
              id="password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Type password…"
              className="rounded-xl border border-slate-700 bg-slate-950/60 px-4 py-3 text-slate-100 placeholder:text-slate-500 outline-none focus:border-slate-500"
              autoComplete="new-password"
              disabled={method === 'sha256-hash'}
            />
          </div>

          <div className="grid gap-2">
            <label className="text-sm font-medium text-slate-200" htmlFor="plaintext">
              Plaintext (what you want to encrypt)
            </label>
            <textarea
              id="plaintext"
              value={plaintext}
              onChange={(e) => setPlaintext(e.target.value)}
              rows={4}
              className="rounded-xl border border-slate-700 bg-slate-950/60 px-4 py-3 text-slate-100 placeholder:text-slate-500 outline-none focus:border-slate-500"
            />
          </div>

          <div className="flex flex-wrap gap-3">
            {method === 'password-aesgcm' ? (
              <>
                <button
                  type="button"
                  onClick={handleEncrypt}
                  disabled={!canEncrypt}
                  className="rounded-xl bg-indigo-500 px-4 py-3 font-medium text-white disabled:opacity-50 disabled:cursor-not-allowed hover:bg-indigo-400"
                >
                  {busy === 'encrypt' ? 'Encrypting…' : 'Encrypt'}
                </button>

                <button
                  type="button"
                  onClick={handleDecrypt}
                  disabled={!canDecrypt}
                  className="rounded-xl bg-emerald-500 px-4 py-3 font-medium text-white disabled:opacity-50 disabled:cursor-not-allowed hover:bg-emerald-400"
                >
                  {busy === 'decrypt' ? 'Decrypting…' : 'Decrypt'}
                </button>
              </>
            ) : null}

            {method === 'sha256-hash' ? (
              <button
                type="button"
                onClick={handleHash}
                disabled={!canHash}
                className="rounded-xl bg-indigo-500 px-4 py-3 font-medium text-white disabled:opacity-50 disabled:cursor-not-allowed hover:bg-indigo-400"
              >
                {busy === 'hash' ? 'Hashing…' : 'Hash'}
              </button>
            ) : null}

            {method === 'hmac-sha256' ? (
              <>
                <button
                  type="button"
                  onClick={handleHmacSign}
                  disabled={!canSign}
                  className="rounded-xl bg-indigo-500 px-4 py-3 font-medium text-white disabled:opacity-50 disabled:cursor-not-allowed hover:bg-indigo-400"
                >
                  {busy === 'sign' ? 'Signing…' : 'Sign'}
                </button>
                <button
                  type="button"
                  onClick={handleHmacVerify}
                  disabled={!canVerify}
                  className="rounded-xl bg-emerald-500 px-4 py-3 font-medium text-white disabled:opacity-50 disabled:cursor-not-allowed hover:bg-emerald-400"
                >
                  {busy === 'verify' ? 'Verifying…' : 'Verify'}
                </button>
              </>
            ) : null}
          </div>

          {error ? (
            <div className="rounded-xl border border-red-900/50 bg-red-950/40 px-4 py-3 text-sm text-red-200">{error}</div>
          ) : null}

          {method === 'password-aesgcm' ? (
            <>
              <div className="grid gap-2">
                <label className="text-sm font-medium text-slate-200" htmlFor="encrypted">
                  Encrypted package (JSON)
                </label>
                <textarea
                  id="encrypted"
                  value={encryptedJson}
                  onChange={(e) => setEncryptedJson(e.target.value)}
                  rows={8}
                  placeholder="Click Encrypt to generate…"
                  className="font-mono rounded-xl border border-slate-700 bg-slate-950/60 px-4 py-3 text-slate-100 placeholder:text-slate-500 outline-none focus:border-slate-500"
                />
              </div>

              <div className="grid gap-2">
                <label className="text-sm font-medium text-slate-200" htmlFor="decrypted">
                  Decrypted plaintext
                </label>
                <textarea
                  id="decrypted"
                  value={decryptedText}
                  readOnly
                  rows={4}
                  placeholder="Click Decrypt to see result…"
                  className="rounded-xl border border-slate-700 bg-slate-950/40 px-4 py-3 text-slate-100 placeholder:text-slate-500 outline-none"
                />
              </div>
            </>
          ) : null}

          {method === 'sha256-hash' ? (
            <div className="grid gap-2">
              <div className="text-sm font-medium text-slate-200">SHA-256 digest (hex)</div>
              <div className="font-mono rounded-xl border border-slate-700 bg-slate-950/40 px-4 py-3 text-xs text-slate-200 break-all">
                {hashHex || 'Click Hash to compute…'}
              </div>
            </div>
          ) : null}

          {method === 'hmac-sha256' ? (
            <div className="grid gap-2">
              <label className="text-sm font-medium text-slate-200" htmlFor="hmac">
                HMAC signature (base64)
              </label>
              <textarea
                id="hmac"
                value={hmacB64}
                onChange={(e) => setHmacB64(e.target.value)}
                rows={3}
                placeholder="Click Sign to generate…"
                className="font-mono rounded-xl border border-slate-700 bg-slate-950/60 px-4 py-3 text-slate-100 placeholder:text-slate-500 outline-none focus:border-slate-500"
              />
              <div className="text-sm text-slate-300">
                Verify result:{' '}
                <span className={hmacVerified === null ? 'text-slate-500' : hmacVerified ? 'text-emerald-300' : 'text-red-300'}>
                  {hmacVerified === null ? '—' : hmacVerified ? 'valid' : 'invalid'}
                </span>
              </div>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  )
}

export default App
