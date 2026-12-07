/**
 * Meridian WebCrypto Envelope Engine (Zero Dependency)
 * Optional user-held passphrase encryption using PBKDF2-SHA256 & AES-256-GCM.
 * Never transmits or persists the passphrase itself. Since Fix 155 the
 * derived session key may rest on this device only, inside the idle
 * window, so a reload is not a departure; every true lock wipes it.
 */

const VaultCrypto = {
  FORMAT_TAG: 'meridian-aesgcm-v1',
  PBKDF2_ITERATIONS: 600000,
  LEGACY_PBKDF2_ITERATIONS: 150000,
  MIN_PASSPHRASE_LENGTH: 10,
  VERIFIER_PLAINTEXT: 'MERIDIAN-VAULT-VERIFIED-V1',
  _sessionKey: null,
  _needsUnlock: false,

  _isPublicEdition() {
    if (typeof window === 'undefined') return false;
    if (window.MERIDIAN_EDITION === 'public') return true;
    const host = (window.location && window.location.hostname) || '';
    if (host.includes('meridian-coaching')) return true;
    return Boolean(window.location && window.location.search && window.location.search.includes('edition=public'));
  },

  getMetaStorageKey() {
    return this._isPublicEdition() ? 'meridian_vault_crypto_public' : 'meridian_vault_crypto_personal';
  },

  isSupported() {
    return typeof window !== 'undefined' && Boolean(window.crypto && window.crypto.subtle);
  },

  getMeta() {
    try {
      const raw = localStorage.getItem(this.getMetaStorageKey());
      return raw ? JSON.parse(raw) : null;
    } catch (e) {
      return null;
    }
  },

  setMeta(meta) {
    try {
      if (meta) {
        localStorage.setItem(this.getMetaStorageKey(), JSON.stringify(meta));
      } else {
        localStorage.removeItem(this.getMetaStorageKey());
      }
    } catch (e) {}
  },

  sanitizeMeta(meta) {
    if (!meta || typeof meta !== 'object') return null;
    if (meta.enabled !== true) return null;
    if (typeof meta.salt !== 'string' || typeof meta.verifierIv !== 'string' || typeof meta.verifierCt !== 'string') {
      return null;
    }
    const iters = Number(meta.iterations);
    if (!Number.isFinite(iters) || iters < 100000 || iters > 5000000) return null;
    const b64Re = /^[A-Za-z0-9+/=]{12,256}$/;
    if (!b64Re.test(meta.salt) || !b64Re.test(meta.verifierIv) || !b64Re.test(meta.verifierCt)) {
      return null;
    }
    return {
      enabled: true,
      iterations: Math.round(iters),
      salt: meta.salt,
      verifierIv: meta.verifierIv,
      verifierCt: meta.verifierCt,
      // Fix 159: the moment a person last decided this seal's fate
      // (set it, here). Copies carry it so devices can compare
      // decisions, not arrivals. It is never fabricated: a meta that
      // predates the stamp falls back to its own updatedAt — which
      // was written at the same enable moment — and a meta with
      // neither honestly carries an empty stamp.
      decisionAt: typeof meta.decisionAt === 'string' && meta.decisionAt
        ? meta.decisionAt
        : (typeof meta.updatedAt === 'string' && meta.updatedAt ? meta.updatedAt : ''),
      updatedAt: typeof meta.updatedAt === 'string' && meta.updatedAt ? meta.updatedAt : new Date().toISOString()
    };
  },

  isEnabled() {
    const meta = this.getMeta();
    return Boolean(meta && meta.enabled && meta.salt && meta.verifierIv && meta.verifierCt);
  },

  isUnlocked() {
    return Boolean(this._sessionKey);
  },

  needsUnlock() {
    return this.isEnabled() && !this.isUnlocked();
  },

  _toBase64(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let binary = '';
    const chunk = 0x8000;
    for (let i = 0; i < arr.length; i += chunk) {
      binary += String.fromCharCode.apply(null, arr.subarray(i, i + chunk));
    }
    return btoa(binary);
  },

  _fromBase64(b64) {
    const binary = atob(b64);
    const len = binary.length;
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  },

  async _deriveKey(passphrase, saltBytes, iterations = this.PBKDF2_ITERATIONS, extractable = false) {
    if (!this.isSupported()) {
      throw new Error('WebCrypto is unavailable in this browser context.');
    }
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      'raw',
      enc.encode(passphrase),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations,
        hash: 'SHA-256'
      },
      keyMaterial,
      { name: 'AES-GCM', length: 256 },
      extractable,
      ['encrypt', 'decrypt']
    );
  },

  async _encryptWithKey(key, obj, aadContext = '') {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encoded = new TextEncoder().encode(JSON.stringify(obj));
    const params = { name: 'AES-GCM', iv };
    if (aadContext) {
      params.additionalData = new TextEncoder().encode(String(aadContext));
    }
    const cipherBuf = await crypto.subtle.encrypt(params, key, encoded);
    return {
      _enc: this.FORMAT_TAG,
      ...(aadContext ? { _aad: 1 } : {}),
      iv: this._toBase64(iv),
      ct: this._toBase64(new Uint8Array(cipherBuf))
    };
  },

  async _decryptWithKey(key, envelope, aadContext = '') {
    if (!this.isEncryptedEnvelope(envelope)) return envelope;
    const iv = this._fromBase64(envelope.iv);
    const ct = this._fromBase64(envelope.ct);
    const params = { name: 'AES-GCM', iv };
    if (envelope._aad === 1) {
      params.additionalData = new TextEncoder().encode(String(aadContext || ''));
    }
    const plainBuf = await crypto.subtle.decrypt(params, key, ct);
    return JSON.parse(new TextDecoder().decode(plainBuf));
  },

  isEncryptedEnvelope(payload) {
    return Boolean(
      payload &&
      typeof payload === 'object' &&
      payload._enc === this.FORMAT_TAG &&
      typeof payload.iv === 'string' &&
      typeof payload.ct === 'string'
    );
  },

  async enablePassphrase(passphrase) {
    if (!passphrase || passphrase.length < this.MIN_PASSPHRASE_LENGTH) {
      throw new Error(`Please choose a passphrase of at least ${this.MIN_PASSPHRASE_LENGTH} characters.`);
    }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await this._deriveKey(passphrase, salt, this.PBKDF2_ITERATIONS, true);
    const verifier = await this._encryptWithKey(key, this.VERIFIER_PLAINTEXT);
    const decidedAt = new Date().toISOString();
    const meta = {
      enabled: true,
      iterations: this.PBKDF2_ITERATIONS,
      salt: this._toBase64(salt),
      verifierIv: verifier.iv,
      verifierCt: verifier.ct,
      updatedAt: decidedAt,
      // Fix 159: setting a password is a human decision; stamp it.
      decisionAt: decidedAt
    };
    this.setMeta(meta);
    this.recordPassphraseDecision('set', decidedAt);
    this._sessionKey = key;
    this._needsUnlock = false;
    await this._persistSessionKey(Date.now());
    return meta;
  },

  async unlock(passphrase, metaOverride = null) {
    const meta = metaOverride || this.getMeta();
    if (!meta || !meta.salt || !meta.verifierIv || !meta.verifierCt) {
      throw new Error('There is no password on this Vault.');
    }
    const salt = this._fromBase64(meta.salt);
    const iterations = meta.iterations || this.LEGACY_PBKDF2_ITERATIONS;
    const candidateKey = await this._deriveKey(passphrase, salt, iterations, true);
    try {
      const check = await this._decryptWithKey(candidateKey, {
        _enc: this.FORMAT_TAG,
        iv: meta.verifierIv,
        ct: meta.verifierCt
      });
      if (check !== this.VERIFIER_PLAINTEXT) {
        throw new Error('Verification mismatch');
      }
      if (metaOverride && !this.isEnabled()) {
        this.setMeta(metaOverride);
      }
      this._sessionKey = candidateKey;
      this._needsUnlock = false;
      await this._persistSessionKey(Date.now());
      return true;
    } catch (e) {
      throw new Error('That password does not match. Please try again.');
    }
  },

  // Fix 165: the one-step change, in three parts. Verifying the
  // current password derives a candidate key and proves it against
  // the verifier, exactly as unlock does — but touches no session
  // state, so a wrong try changes nothing at all.
  async verifyPassphrase(passphrase) {
    const meta = this.getMeta();
    if (!meta || !meta.salt || !meta.verifierIv || !meta.verifierCt) return false;
    try {
      const salt = this._fromBase64(meta.salt);
      const iterations = meta.iterations || this.LEGACY_PBKDF2_ITERATIONS;
      const candidateKey = await this._deriveKey(passphrase, salt, iterations, true);
      const check = await this._decryptWithKey(candidateKey, {
        _enc: this.FORMAT_TAG,
        iv: meta.verifierIv,
        ct: meta.verifierCt
      });
      return check === this.VERIFIER_PLAINTEXT;
    } catch (e) {
      return false;
    }
  },

  // Build the new seal — a fresh salt, a fresh key, a fresh
  // verifier, and a fresh decision stamp: a change is a decision,
  // and it travels under the same rule as a setting (Fixes
  // 159/163). Nothing is installed here; the caller writes the
  // record under the new key first, and commits only once the
  // new seal has landed.
  async buildRekey(newPassphrase) {
    if (!newPassphrase || newPassphrase.length < this.MIN_PASSPHRASE_LENGTH) {
      throw new Error(`Please choose a passphrase of at least ${this.MIN_PASSPHRASE_LENGTH} characters.`);
    }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await this._deriveKey(newPassphrase, salt, this.PBKDF2_ITERATIONS, true);
    const verifier = await this._encryptWithKey(key, this.VERIFIER_PLAINTEXT);
    const decidedAt = new Date().toISOString();
    const meta = {
      enabled: true,
      iterations: this.PBKDF2_ITERATIONS,
      salt: this._toBase64(salt),
      verifierIv: verifier.iv,
      verifierCt: verifier.ct,
      updatedAt: decidedAt,
      decisionAt: decidedAt
    };
    return { meta, key };
  },

  async encryptWithKey(key, obj, aadContext = '') {
    return this._encryptWithKey(key, obj, aadContext);
  },

  // Install a built seal: the meta, the decision record and the
  // session key change in one breath, and the persisted session
  // (Fix 155) is re-kept under the new key.
  async commitRekey(meta, key) {
    this.setMeta(meta);
    this.recordPassphraseDecision('set', meta.decisionAt);
    this._sessionKey = key;
    this._needsUnlock = false;
    await this._persistSessionKey(Date.now());
  },

  lock() {
    this._sessionKey = null;
    this._needsUnlock = this.isEnabled();
    this.clearPersistedSession();
  },

  disablePassphrase() {
    this._sessionKey = null;
    this._needsUnlock = false;
    this.setMeta(null);
    this.recordPassphraseDecision('removed');
    this.clearPersistedSession();
  },

  _isoTs(iso) {
    if (!iso || typeof iso !== 'string') return 0;
    const ts = new Date(iso).getTime();
    return Number.isFinite(ts) ? ts : 0;
  },

  // Fix 163: decisions outrank copies — one rule, one home. Fix 159
  // taught the Drive engine to compare password decisions rather
  // than arrivals; the reading of this device's standing decision
  // lives here, beside the meta it reads, so the Firebase engine
  // (Fix 163) and the Drive engine (which delegates to this) can
  // never drift into two dialects of the rule. The decision record
  // is written by enablePassphrase and disablePassphrase themselves
  // — the two choke points every setting and removal passes
  // through — so no caller can forget to witness a decision.
  getDecisionStorageKey() {
    return this._isPublicEdition() ? 'meridian_vault_decision_public' : 'meridian_vault_decision_personal';
  },

  recordPassphraseDecision(kind, atIso) {
    try {
      const at = typeof atIso === 'string' && atIso ? atIso : new Date().toISOString();
      localStorage.setItem(this.getDecisionStorageKey(), JSON.stringify({ kind, at }));
    } catch (e) {}
  },

  // This device's standing password decision: while a password
  // stands, from the live meta's decisionAt (falling back to its
  // updatedAt — the pre-stamp fallback of Fix 159, since updatedAt
  // was always written at the enable moment); once the password is
  // gone, from the removal witnesses — the decision record above,
  // and, for removals made before the record existed, the Drive
  // service's passphraseDisabledAt stamp, the only witness those
  // removals left. The latest of the witnesses speaks. A device
  // that has done neither has made no decision at all (null) —
  // the fresh-device case, where a copy's seal may rightly land.
  localPassphraseDecision() {
    if (this.isEnabled()) {
      const meta = this.getMeta() || {};
      const at = this._isoTs(meta.decisionAt) || this._isoTs(meta.updatedAt);
      return at ? { kind: 'set', at } : null;
    }
    let removedAt = 0;
    try {
      const raw = localStorage.getItem(this.getDecisionStorageKey());
      const rec = raw ? JSON.parse(raw) : null;
      if (rec && rec.kind === 'removed') {
        removedAt = Math.max(removedAt, this._isoTs(rec.at));
      }
    } catch (e) {}
    try {
      const key = this._isPublicEdition() ? 'meridian_gdrive_state_public' : 'meridian_gdrive_state_personal';
      const raw = localStorage.getItem(key);
      const state = raw ? JSON.parse(raw) : null;
      if (state) {
        removedAt = Math.max(removedAt, this._isoTs(state.passphraseDisabledAt));
      }
    } catch (e) {}
    return removedAt ? { kind: 'removed', at: removedAt } : null;
  },

  // Fix 155: one rule for absence. The unlock may survive a reload
  // inside the idle window, because a reload is not a departure —
  // Meridian locks on the Lock tap or after the full quiet window,
  // and on nothing else. What rests on the device is the derived
  // session key (never the passphrase), beside the last-activity
  // moment; it is restored only after it proves itself against the
  // verifier, exactly as a typed password must, and every true lock
  // wipes it.
  getSessionStorageKey() {
    return this._isPublicEdition() ? 'meridian_vault_session_public' : 'meridian_vault_session_personal';
  },

  async _persistSessionKey(activityAt) {
    try {
      if (!this._sessionKey || !this.isSupported()) return false;
      const raw = await crypto.subtle.exportKey('raw', this._sessionKey);
      const entry = {
        k: this._toBase64(new Uint8Array(raw)),
        at: Number(activityAt) > 0 ? Number(activityAt) : Date.now()
      };
      localStorage.setItem(this.getSessionStorageKey(), JSON.stringify(entry));
      return true;
    } catch (e) {
      return false;
    }
  },

  touchPersistedSession(activityAt) {
    try {
      const entry = this._readPersistedSession();
      if (!entry) return;
      const at = Number(activityAt) > 0 ? Number(activityAt) : Date.now();
      if (at === entry.at) return;
      localStorage.setItem(this.getSessionStorageKey(), JSON.stringify({ k: entry.k, at }));
    } catch (e) {}
  },

  clearPersistedSession() {
    try {
      localStorage.removeItem(this.getSessionStorageKey());
    } catch (e) {}
  },

  _readPersistedSession() {
    try {
      const raw = localStorage.getItem(this.getSessionStorageKey());
      if (!raw) return null;
      const entry = JSON.parse(raw);
      if (!entry || typeof entry.k !== 'string' || !entry.k) return null;
      const at = Number(entry.at);
      if (!Number.isFinite(at) || at <= 0) return null;
      if (this._fromBase64(entry.k).length !== 32) return null;
      return { k: entry.k, at };
    } catch (e) {
      return null;
    }
  },

  async tryRestoreSession(windowMs, timerRunning) {
    try {
      if (!this.isSupported() || !this.isEnabled() || this.isUnlocked()) return false;
      let raw = null;
      try { raw = localStorage.getItem(this.getSessionStorageKey()); } catch (e) {}
      if (!raw) return false;
      const entry = this._readPersistedSession();
      if (!entry) {
        this.clearPersistedSession();
        return false;
      }
      const withinWindow = Number(windowMs) > 0 && (Date.now() - entry.at) < Number(windowMs);
      if (!withinWindow && !timerRunning) {
        // The quiet window has passed: nothing restorable remains.
        this.clearPersistedSession();
        return false;
      }
      const meta = this.getMeta();
      if (!meta || !meta.verifierIv || !meta.verifierCt) {
        this.clearPersistedSession();
        return false;
      }
      const key = await crypto.subtle.importKey(
        'raw',
        this._fromBase64(entry.k),
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
      );
      const check = await this._decryptWithKey(key, {
        _enc: this.FORMAT_TAG,
        iv: meta.verifierIv,
        ct: meta.verifierCt
      });
      if (check !== this.VERIFIER_PLAINTEXT) {
        this.clearPersistedSession();
        return false;
      }
      this._sessionKey = key;
      this._needsUnlock = false;
      // The return itself is presence: the stored clock starts from
      // this moment, as the app's own activity clock does at boot.
      this.touchPersistedSession(Date.now());
      return true;
    } catch (e) {
      this.clearPersistedSession();
      return false;
    }
  },

  async encryptObject(obj, aadContext = '') {
    if (!this.isEnabled() || !this._sessionKey) {
      throw new Error('Vault passphrase key is not unlocked.');
    }
    return this._encryptWithKey(this._sessionKey, obj, aadContext);
  },

  async decryptObject(payload, aadContext = '') {
    if (!this.isEncryptedEnvelope(payload)) return payload;
    if (!this._sessionKey) {
      this._needsUnlock = true;
      throw new Error('Vault is locked. Unlock with your passphrase to view encrypted records.');
    }
    return this._decryptWithKey(this._sessionKey, payload, aadContext);
  },

  async encryptWithPassphrase(passphrase, obj, meta, aadContext = '') {
    const salt = this._fromBase64(meta.salt);
    const key = await this._deriveKey(passphrase, salt, meta.iterations || this.PBKDF2_ITERATIONS);
    return this._encryptWithKey(key, obj, aadContext);
  },

  async decryptWithPassphrase(passphrase, meta, envelope, aadContext = '') {
    if (!this.isEncryptedEnvelope(envelope)) return envelope;
    const salt = this._fromBase64(meta.salt);
    const key = await this._deriveKey(passphrase, salt, meta.iterations || this.PBKDF2_ITERATIONS);
    return this._decryptWithKey(key, envelope, aadContext);
  }
};
