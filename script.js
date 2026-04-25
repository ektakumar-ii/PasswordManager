/* ===================================================================
   Password Vault — pure JS, no dependencies
   Uses Web Crypto API (AES-GCM + PBKDF2) for real encryption.
   ===================================================================*/

// ---------- localStorage keys ----------
const KEY_VAULT = 'pv_vault';        // { salt, verifier, credentials: [{site, user, encPass}] }
const PBKDF2_ITERATIONS = 250000;    // industry-standard iteration count

// ---------- Encryption key (in memory only — never stored) ----------
let derivedKey = null;
let currentVault = null;

// ---------- DOM ----------
const $ = (id) => document.getElementById(id);

// ===================================================================
// CRYPTO HELPERS — uses browser's built-in Web Crypto API
// ===================================================================

/**
 * Derive an AES-GCM key from the master password using PBKDF2.
 * The same password + same salt always produces the same key.
 */
async function deriveKey(password, salt) {
    const enc = new TextEncoder();
    const baseKey = await crypto.subtle.importKey(
        'raw',
        enc.encode(password),
        'PBKDF2',
        false,
        ['deriveKey']
    );
    return crypto.subtle.deriveKey(
        {
            name: 'PBKDF2',
            salt: salt,
            iterations: PBKDF2_ITERATIONS,
            hash: 'SHA-256'
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt']
    );
}

/** Encrypt a string with the derived key. Returns base64 string of iv+ciphertext. */
async function encrypt(text, key) {
    const enc = new TextEncoder();
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        enc.encode(text)
    );
    // Combine iv + ciphertext into a single buffer, then base64-encode
    const combined = new Uint8Array(iv.length + ciphertext.byteLength);
    combined.set(iv, 0);
    combined.set(new Uint8Array(ciphertext), iv.length);
    return bytesToBase64(combined);
}

/** Decrypt a base64 string back to text. */
async function decrypt(b64, key) {
    const combined = base64ToBytes(b64);
    const iv = combined.slice(0, 12);
    const ciphertext = combined.slice(12);
    const decrypted = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: iv },
        key,
        ciphertext
    );
    return new TextDecoder().decode(decrypted);
}

// ---------- byte <-> base64 helpers ----------
function bytesToBase64(bytes) {
    let binary = '';
    bytes.forEach(b => binary += String.fromCharCode(b));
    return btoa(binary);
}
function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
}

// ===================================================================
// VAULT STORAGE
// ===================================================================

function loadVault() {
    const raw = localStorage.getItem(KEY_VAULT);
    if (!raw) return null;
    try { return JSON.parse(raw); } catch { return null; }
}

function saveVault(vault) {
    localStorage.setItem(KEY_VAULT, JSON.stringify(vault));
}

// ===================================================================
// SCREEN ROUTING
// ===================================================================

function showScreen(id) {
    ['setupScreen', 'loginScreen', 'dashboard'].forEach(s => {
        $(s).classList.add('hidden');
    });
    $(id).classList.remove('hidden');
}

function init() {
    const vault = loadVault();
    if (!vault) {
        showScreen('setupScreen');
    } else {
        showScreen('loginScreen');
        $('loginPassword').focus();
    }
}

// ===================================================================
// SETUP (first-time)
// ===================================================================

$('setupPassword').addEventListener('input', updateStrengthMeter);

function updateStrengthMeter() {
    const pw = $('setupPassword').value;
    const bar = $('strengthBar');
    const text = $('strengthText');

    let score = 0;
    if (pw.length >= 8) score++;
    if (pw.length >= 12) score++;
    if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
    if (/\d/.test(pw)) score++;
    if (/[^A-Za-z0-9]/.test(pw)) score++;

    const levels = [
        { w: '0%',   c: '#ef4444', t: '' },
        { w: '20%',  c: '#ef4444', t: 'Very weak' },
        { w: '40%',  c: '#f59e0b', t: 'Weak' },
        { w: '60%',  c: '#f59e0b', t: 'Okay' },
        { w: '80%',  c: '#10b981', t: 'Strong' },
        { w: '100%', c: '#10b981', t: 'Very strong' }
    ];
    const lvl = levels[score];
    bar.style.width = lvl.w;
    bar.style.background = lvl.c;
    text.textContent = lvl.t;
    text.style.color = lvl.c;
}

$('setupBtn').addEventListener('click', setupVault);
$('setupConfirm').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') setupVault();
});

async function setupVault() {
    const pw = $('setupPassword').value;
    const confirm = $('setupConfirm').value;
    const errEl = $('setupError');
    errEl.textContent = '';

    if (pw.length < 8) {
        errEl.textContent = 'Password must be at least 8 characters.';
        return;
    }
    if (pw !== confirm) {
        errEl.textContent = 'Passwords do not match.';
        return;
    }

    // Generate a random salt — unique to this vault
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(pw, salt);

    // Encrypt a known string ("verifier") so we can validate the password later.
    // If decryption succeeds on next login, the password is correct.
    const verifier = await encrypt('VAULT_OK', key);

    const vault = {
        salt: bytesToBase64(salt),
        verifier: verifier,
        credentials: []
    };
    saveVault(vault);

    derivedKey = key;
    currentVault = vault;
    enterDashboard();
}

// ===================================================================
// LOGIN
// ===================================================================

$('loginBtn').addEventListener('click', login);
$('loginPassword').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') login();
});

async function login() {
    const pw = $('loginPassword').value;
    const errEl = $('loginError');
    errEl.textContent = '';

    if (!pw) {
        errEl.textContent = 'Enter your master password.';
        return;
    }

    const vault = loadVault();
    const salt = base64ToBytes(vault.salt);
    const key = await deriveKey(pw, salt);

    // Try to decrypt the verifier to confirm the password is correct
    try {
        const result = await decrypt(vault.verifier, key);
        if (result !== 'VAULT_OK') throw new Error('bad verifier');
    } catch {
        errEl.textContent = 'Incorrect master password.';
        $('loginPassword').value = '';
        return;
    }

    derivedKey = key;
    currentVault = vault;
    $('loginPassword').value = '';
    enterDashboard();
}

// ---------- Reset vault (panic button) ----------
$('resetBtn').addEventListener('click', () => {
    if (confirm('This will permanently delete ALL saved credentials. Continue?')) {
        localStorage.removeItem(KEY_VAULT);
        location.reload();
    }
});

// ===================================================================
// DASHBOARD
// ===================================================================

async function enterDashboard() {
    showScreen('dashboard');
    await renderCredentials();
    $('newSite').focus();
}

// ---------- Logout ----------
$('logoutBtn').addEventListener('click', () => {
    derivedKey = null;
    currentVault = null;
    $('searchInput').value = '';
    showScreen('loginScreen');
    $('loginPassword').focus();
});

// ---------- Add credential ----------
$('addBtn').addEventListener('click', addCredential);
['newSite', 'newUser', 'newPass'].forEach(id => {
    $(id).addEventListener('keydown', (e) => {
        if (e.key === 'Enter') addCredential();
    });
});

async function addCredential() {
    const site = $('newSite').value.trim();
    const user = $('newUser').value.trim();
    const pass = $('newPass').value;
    const errEl = $('addError');
    errEl.textContent = '';

    if (!site || !user || !pass) {
        errEl.textContent = 'All fields are required.';
        return;
    }

    const encPass = await encrypt(pass, derivedKey);
    currentVault.credentials.push({
        id: Date.now().toString(36) + Math.random().toString(36).slice(2, 7),
        site,
        user,
        encPass
    });
    saveVault(currentVault);

    $('newSite').value = '';
    $('newUser').value = '';
    $('newPass').value = '';

    await renderCredentials();
    showToast('✓ Credential saved', 'success');
    $('newSite').focus();
}

// ---------- Generate strong password ----------
$('generatePassBtn').addEventListener('click', () => {
    const charset = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=';
    const length = 16;
    const arr = new Uint32Array(length);
    crypto.getRandomValues(arr);
    let pw = '';
    for (let i = 0; i < length; i++) pw += charset[arr[i] % charset.length];
    $('newPass').value = pw;
    $('newPass').type = 'text';
    setTimeout(() => { $('newPass').type = 'password'; }, 1500);
});

// ---------- Search filter ----------
$('searchInput').addEventListener('input', renderCredentials);

// ---------- Render credentials ----------
async function renderCredentials() {
    const listEl = $('credentialsList');
    const emptyEl = $('emptyState');
    const noResEl = $('noResults');
    const countEl = $('credCount');
    const query = $('searchInput').value.trim().toLowerCase();

    listEl.innerHTML = '';
    emptyEl.classList.add('hidden');
    noResEl.classList.add('hidden');

    const all = currentVault.credentials;
    countEl.textContent = `Your Credentials (${all.length})`;

    if (all.length === 0) {
        emptyEl.classList.remove('hidden');
        return;
    }

    const filtered = query
        ? all.filter(c =>
            c.site.toLowerCase().includes(query) ||
            c.user.toLowerCase().includes(query)
          )
        : all;

    if (filtered.length === 0) {
        noResEl.classList.remove('hidden');
        return;
    }

    // Build cards
    for (const cred of filtered) {
        const card = document.createElement('div');
        card.className = 'credential-card';
        card.dataset.id = cred.id;
        card.innerHTML = `
            <div class="cred-header">
                <div class="cred-site">${escapeHtml(cred.site)}</div>
            </div>
            <div class="cred-row">
                <span class="cred-label">User</span>
                <span class="cred-value">${escapeHtml(cred.user)}</span>
            </div>
            <div class="cred-row">
                <span class="cred-label">Pass</span>
                <span class="cred-value password-hidden" data-pw-display>••••••••••</span>
            </div>
            <div class="cred-actions">
                <button class="action-btn" data-action="toggle" title="Show/Hide password">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path>
                        <circle cx="12" cy="12" r="3"></circle>
                    </svg>
                    <span>Show</span>
                </button>
                <button class="action-btn" data-action="copy" title="Copy password">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
                        <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>
                    </svg>
                    <span>Copy</span>
                </button>
                <button class="action-btn danger" data-action="delete" title="Delete">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <polyline points="3 6 5 6 21 6"></polyline>
                        <path d="M19 6l-2 14a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2L5 6"></path>
                        <path d="M10 11v6M14 11v6"></path>
                    </svg>
                    <span>Delete</span>
                </button>
            </div>
        `;
        listEl.appendChild(card);
    }

    // Attach event listeners (event delegation would also work)
    listEl.querySelectorAll('.action-btn').forEach(btn => {
        btn.addEventListener('click', handleCardAction);
    });
}

// ---------- Card action handler ----------
async function handleCardAction(e) {
    const btn = e.currentTarget;
    const card = btn.closest('.credential-card');
    const id = card.dataset.id;
    const action = btn.dataset.action;
    const cred = currentVault.credentials.find(c => c.id === id);
    if (!cred) return;

    if (action === 'toggle') {
        const pwEl = card.querySelector('[data-pw-display]');
        const labelEl = btn.querySelector('span');
        if (pwEl.classList.contains('password-hidden')) {
            const plain = await decrypt(cred.encPass, derivedKey);
            pwEl.textContent = plain;
            pwEl.classList.remove('password-hidden');
            labelEl.textContent = 'Hide';
        } else {
            pwEl.textContent = '••••••••••';
            pwEl.classList.add('password-hidden');
            labelEl.textContent = 'Show';
        }
    }

    if (action === 'copy') {
        try {
            const plain = await decrypt(cred.encPass, derivedKey);
            await navigator.clipboard.writeText(plain);
            showToast('✓ Copied to clipboard', 'success');
        } catch {
            showToast('✗ Could not copy', 'error');
        }
    }

    if (action === 'delete') {
        if (!confirm(`Delete credential for "${cred.site}"?`)) return;
        currentVault.credentials = currentVault.credentials.filter(c => c.id !== id);
        saveVault(currentVault);
        await renderCredentials();
        showToast('✓ Deleted', 'success');
    }
}

// ===================================================================
// UTILITIES
// ===================================================================

// Prevent XSS when injecting user data into HTML
function escapeHtml(str) {
    return str.replace(/[&<>"']/g, ch => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[ch]));
}

let toastTimeout;
function showToast(msg, type = 'success') {
    const t = $('toast');
    t.textContent = msg;
    t.className = 'toast ' + type;
    t.classList.remove('hidden');
    clearTimeout(toastTimeout);
    toastTimeout = setTimeout(() => t.classList.add('hidden'), 2000);
}

// ===================================================================
// START
// ===================================================================
init();
