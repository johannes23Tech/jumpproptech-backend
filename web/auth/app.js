/* ==========================================================================
   JUMP PROPTECH — Authentication frontend
   Connects to the JUMP PROPTECH PHP/MongoAuth API (never to MongoDB directly).
   ========================================================================== */

(function () {
  'use strict';

  // --------------------------------------------------------------------------
  // Configuration
  // --------------------------------------------------------------------------
  const scriptEl = document.currentScript;
  const DATA_BASE = scriptEl && scriptEl.dataset.apiBase ? scriptEl.dataset.apiBase : '';

  function defaultApiBase() {
    if (DATA_BASE) return DATA_BASE;
    // Heuristic for sub-folder installs (e.g. XAMPP: /jumpproptech-backend/...).
    const path = window.location.pathname;
    const match = path.match(/^(\/[^\/]*proptech[^\/]*)/i);
    if (match) return match[1] + '/api';
    return '/api';
  }

  const CONFIG = {
    API_BASE: defaultApiBase(),
    TOKEN_KEY: 'jpt_session_token',
    USER_KEY: 'jpt_session_user',
    REMEMBER_KEY: 'jpt_remember_me',
    OTP_EXPIRY_SECONDS: 10 * 60, // 10 minutes, mirrors backend email_otp expiry
  };

  // --------------------------------------------------------------------------
  // DOM refs
  // --------------------------------------------------------------------------
  const screens = {
    login: document.getElementById('screen-login'),
    signup: document.getElementById('screen-signup'),
    forgot: document.getElementById('screen-forgot'),
    otp: document.getElementById('screen-otp'),
    reset: document.getElementById('screen-reset'),
    loggedin: document.getElementById('screen-loggedin'),
  };

  const forms = {
    login: document.getElementById('form-login'),
    signup: document.getElementById('form-signup'),
    forgot: document.getElementById('form-forgot'),
    otp: document.getElementById('form-otp'),
    reset: document.getElementById('form-reset'),
  };

  const toasts = {
    login: document.getElementById('toast-login'),
    signup: document.getElementById('toast-signup'),
    forgot: document.getElementById('toast-forgot'),
    otp: document.getElementById('toast-otp'),
    reset: document.getElementById('toast-reset'),
  };

  const btns = {
    login: document.getElementById('btn-login'),
    signup: document.getElementById('btn-signup'),
    forgot: document.getElementById('btn-forgot'),
    otpVerify: document.getElementById('btn-otp-verify'),
    resendOtp: document.getElementById('btn-resend-otp'),
    reset: document.getElementById('btn-reset'),
    logout: document.getElementById('btn-logout'),
    google: document.getElementById('btn-google'),
    apple: document.getElementById('btn-apple'),
  };

  // --------------------------------------------------------------------------
  // State
  // --------------------------------------------------------------------------
  const state = {
    otpEmail: '',
    otpTimerId: null,
    otpSecondsRemaining: 0,
  };

  // --------------------------------------------------------------------------
  // Helpers
  // --------------------------------------------------------------------------
  function showToast(screen, { type, message }) {
    const el = toasts[screen];
    if (!el || !message) return;
    el.className = 'toast toast--' + (type || 'info');
    el.textContent = message;
    el.style.display = 'block';
    clearTimeout(el._hideTimer);
    el._hideTimer = setTimeout(() => {
      el.style.display = 'none';
    }, type === 'success' ? 5000 : 7000);
  }

  function clearToast(screen) {
    const el = toasts[screen];
    if (el) {
      el.style.display = 'none';
      clearTimeout(el._hideTimer);
    }
  }

  function setScreen(name) {
    Object.values(screens).forEach((s) => s.classList.remove('active'));
    const target = screens[name];
    if (target) target.classList.add('active');

    // Focus first OTP digit when the verification screen opens.
    if (name === 'otp') {
      const first = document.getElementById('otp-1');
      if (first) first.focus();
    }

    // Accessible title
    const titles = {
      login: 'Sign in — Jump PropTech',
      signup: 'Create account — Jump PropTech',
      forgot: 'Forgot password — Jump PropTech',
      otp: 'Verify email — Jump PropTech',
      reset: 'Reset password — Jump PropTech',
      loggedin: 'Signed in — Jump PropTech',
    };
    document.title = titles[name] || 'Jump PropTech';
    clearAllToasts();
  }

  function clearAllToasts() {
    Object.keys(toasts).forEach((k) => clearToast(k));
  }

  function setLoading(btn, isLoading) {
    if (!btn) return;
    btn.disabled = isLoading;
    btn.setAttribute('aria-busy', String(isLoading));
    const original = btn.dataset.originalText;
    if (isLoading && !original) {
      btn.dataset.originalText = btn.textContent;
      btn.textContent = 'Please wait…';
    } else if (!isLoading && original) {
      btn.textContent = original;
      delete btn.dataset.originalText;
    }
  }

  function showFieldError(input, message) {
    // Remove existing
    const existing = input.parentElement.querySelector('.field-error');
    if (existing) existing.remove();
    input.classList.add('input-error');
    if (message) {
      const err = document.createElement('p');
      err.className = 'field-error';
      err.textContent = message;
      err.style.color = 'var(--color-error)';
      err.style.fontSize = 'var(--fs-hint)';
      err.style.margin = '4px 0 0';
      input.parentElement.appendChild(err);
    }
  }

  function clearFieldError(input) {
    input.classList.remove('input-error');
    const existing = input.parentElement.querySelector('.field-error');
    if (existing) existing.remove();
  }

  function clearFormErrors(form) {
    form.querySelectorAll('input').forEach(clearFieldError);
  }

  // --------------------------------------------------------------------------
  // Validation
  // --------------------------------------------------------------------------
  function isEmail(value) {
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
  }

  // Mirrors backend policy: 8–12 chars, upper+lower+number+symbol, not common.
  function validatePassword(value) {
    if (!value) return 'Password is required.';
    const len = value.length;
    if (len < 8 || len > 12) return 'Password must be 8–12 characters.';
    if (!/[A-Z]/.test(value) || !/[a-z]/.test(value) || !/[0-9]/.test(value) || !/[^A-Za-z0-9\s]/.test(value)) {
      return 'Password needs uppercase, lowercase, a number and a symbol.';
    }
    const common = ['password1!', 'welcome1!', 'qwerty1!', 'admin123!', 'p@ssw0rd', 'test1234!', 'letmein1!'];
    if (common.includes(value.toLowerCase())) return 'Password is too common.';
    return null;
  }

  // South African phone: after +27, expect 9 digits (mobile). Accept 7–10 digits.
  function validateSAPhone(raw) {
    const digits = String(raw).replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 10) return 'Enter a valid South African phone number.';
    return null;
  }

  function normalizeSAPhone(raw) {
    const digits = String(raw).replace(/\D/g, '');
    // Backend sms_normalize_phone handles +27 prefix and leading 0. Send E.164.
    if (digits.startsWith('0')) return '+27' + digits.slice(1);
    return '+27' + digits;
  }

  // --------------------------------------------------------------------------
  // API
  // --------------------------------------------------------------------------
  async function api(path, body, { method = 'POST', auth = false } = {}) {
    const url = CONFIG.API_BASE + path;
    const headers = { 'Content-Type': 'application/json' };
    if (auth) {
      const token = sessionStorage.getItem(CONFIG.TOKEN_KEY) || localStorage.getItem(CONFIG.TOKEN_KEY);
      if (token) headers['Authorization'] = 'Bearer ' + token;
    }
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    let data = {};
    try {
      data = await res.json();
    } catch (e) {
      // ignore non-JSON
    }
    if (!res.ok) {
      const err = new Error(data.message || 'Request failed.');
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  // --------------------------------------------------------------------------
  // Session
  // --------------------------------------------------------------------------
  function storeSession(token, user, remember) {
    const store = remember ? localStorage : sessionStorage;
    const other = remember ? sessionStorage : localStorage;
    store.setItem(CONFIG.TOKEN_KEY, token);
    store.setItem(CONFIG.USER_KEY, JSON.stringify(user));
    other.removeItem(CONFIG.TOKEN_KEY);
    other.removeItem(CONFIG.USER_KEY);
    localStorage.setItem(CONFIG.REMEMBER_KEY, remember ? '1' : '0');
  }

  function clearSession() {
    sessionStorage.removeItem(CONFIG.TOKEN_KEY);
    sessionStorage.removeItem(CONFIG.USER_KEY);
    localStorage.removeItem(CONFIG.TOKEN_KEY);
    localStorage.removeItem(CONFIG.USER_KEY);
    localStorage.removeItem(CONFIG.REMEMBER_KEY);
  }

  function getStoredUser() {
    const raw =
      sessionStorage.getItem(CONFIG.USER_KEY) || localStorage.getItem(CONFIG.USER_KEY);
    if (!raw) return null;
    try {
      return JSON.parse(raw);
    } catch (e) {
      return null;
    }
  }

  function hasValidSession() {
    return !!(
      sessionStorage.getItem(CONFIG.TOKEN_KEY) ||
      localStorage.getItem(CONFIG.TOKEN_KEY)
    );
  }

  // --------------------------------------------------------------------------
  // OTP countdown
  // --------------------------------------------------------------------------
  function startOtpCountdown() {
    stopOtpCountdown();
    state.otpSecondsRemaining = CONFIG.OTP_EXPIRY_SECONDS;
    updateOtpTimerDisplay();
    state.otpTimerId = setInterval(() => {
      state.otpSecondsRemaining -= 1;
      updateOtpTimerDisplay();
      if (state.otpSecondsRemaining <= 0) {
        stopOtpCountdown();
        enableOtpResend();
      }
    }, 1000);
  }

  function stopOtpCountdown() {
    if (state.otpTimerId) {
      clearInterval(state.otpTimerId);
      state.otpTimerId = null;
    }
  }

  function updateOtpTimerDisplay() {
    const el = document.getElementById('otp-countdown');
    if (!el) return;
    const m = Math.floor(state.otpSecondsRemaining / 60);
    const s = state.otpSecondsRemaining % 60;
    el.textContent = String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
    const timerEl = document.getElementById('otp-timer');
    if (state.otpSecondsRemaining <= 0) {
      timerEl.textContent = 'Code expired.';
      timerEl.style.color = 'var(--color-error)';
    }
  }

  function enableOtpResend() {
    const btn = btns.resendOtp;
    if (btn) {
      btn.disabled = false;
      btn.textContent = 'Resend code';
    }
  }

  function disableOtpResend() {
    const btn = btns.resendOtp;
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Code sent';
    }
  }

  // --------------------------------------------------------------------------
  // OTP digit inputs
  // --------------------------------------------------------------------------
  function setupOtpInputs() {
    const inputs = [];
    for (let i = 1; i <= 6; i++) {
      inputs.push(document.getElementById('otp-' + i));
    }

    inputs.forEach((input, idx) => {
      input.addEventListener('input', (e) => {
        const val = input.value.replace(/\D/g, '');
        input.value = val;
        if (val.length === 1 && idx < inputs.length - 1) {
          inputs[idx + 1].focus();
        }
        // Auto-verify when all 6 entered
        if (inputs.every((inp) => inp.value.length === 1)) {
          // small delay so UI feels snappy; form submit handles it too
        }
      });

      input.addEventListener('keydown', (e) => {
        if (e.key === 'Backspace' && !input.value && idx > 0) {
          inputs[idx - 1].focus();
        }
      });

      input.addEventListener('paste', (e) => {
        e.preventDefault();
        const paste = (e.clipboardData || window.clipboardData).getData('text').replace(/\D/g, '');
        for (let j = 0; j < 6; j++) {
          if (inputs[j]) inputs[j].value = paste.charAt(j) || '';
        }
        // focus first empty
        const firstEmpty = inputs.findIndex((inp) => !inp.value);
        if (firstEmpty >= 0) inputs[firstEmpty].focus();
      });
    });
  }

  function getOtpCode() {
    let code = '';
    for (let i = 1; i <= 6; i++) {
      code += (document.getElementById('otp-' + i).value || '');
    }
    return code;
  }

  function clearOtpInputs() {
    for (let i = 1; i <= 6; i++) {
      document.getElementById('otp-' + i).value = '';
    }
    document.getElementById('otp-1').focus();
  }

  // --------------------------------------------------------------------------
  // Password visibility toggles
  // --------------------------------------------------------------------------
  function setupToggle(toggleId, inputId) {
    const toggle = document.getElementById(toggleId);
    const input = document.getElementById(inputId);
    if (!toggle || !input) return;
    toggle.addEventListener('click', () => {
      const showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      toggle.setAttribute('aria-pressed', String(!showing));
      toggle.textContent = showing ? 'Show' : 'Hide';
    });
  }

  // --------------------------------------------------------------------------
  // Navigation actions
  // --------------------------------------------------------------------------
  async function handleLogin(e) {
    e.preventDefault();
    clearFormErrors(forms.login);
    clearToast('login');
    setLoading(btns.login, true);

    try {
      const email = document.getElementById('login-email').value.trim().toLowerCase();
      const password = document.getElementById('login-password').value;
      const remember = document.getElementById('login-remember').checked;

      if (!email) { showFieldError(document.getElementById('login-email'), 'Email is required.'); throw new Error('validation'); }
      if (!isEmail(email)) { showFieldError(document.getElementById('login-email'), 'Please enter a valid email address.'); throw new Error('validation'); }
      if (!password) { showFieldError(document.getElementById('login-password'), 'Password is required.'); throw new Error('validation'); }

      const data = await api('/auth/login.php', { email, password });

      if (data.mfa_required) {
        showToast('login', { type: 'error', message: data.message || 'Two-factor authentication is required for this account.' });
        return;
      }

      storeSession(data.token, data.user, remember);
      showToast('login', { type: 'success', message: 'Welcome back, ' + (data.user && data.user.full_name ? data.user.full_name : '') + '.' });
      setTimeout(() => setScreen('loggedin'), 600);
    } catch (err) {
      if (err.message === 'validation') {
        setLoading(btns.login, false);
        return;
      }
      showToast('login', { type: 'error', message: err.message || 'Sign in failed. Please try again.' });
      // Highlight specific fields for credential errors
      if (err.status === 401) {
        showFieldError(document.getElementById('login-password'), 'Invalid email or password.');
        showFieldError(document.getElementById('login-email'), '');
      } else if (err.status === 403) {
        showToast('login', { type: 'error', message: 'This account is inactive. Contact an administrator.' });
      }
      setLoading(btns.login, false);
    }
  }

  async function handleSignup(e) {
    e.preventDefault();
    clearFormErrors(forms.signup);
    clearToast('signup');
    setLoading(btns.signup, true);

    try {
      const fullName = document.getElementById('signup-fullname').value.trim();
      const email = document.getElementById('signup-email').value.trim().toLowerCase();
      const phoneRaw = document.getElementById('signup-phone').value;
      const password = document.getElementById('signup-password').value;
      const confirm = document.getElementById('signup-confirm').value;
      const terms = document.getElementById('signup-terms').checked;

      if (!fullName) { showFieldError(document.getElementById('signup-fullname'), 'Full name is required.'); throw new Error('validation'); }
      if (!email) { showFieldError(document.getElementById('signup-email'), 'Email is required.'); throw new Error('validation'); }
      if (!isEmail(email)) { showFieldError(document.getElementById('signup-email'), 'Please enter a valid email address.'); throw new Error('validation'); }
      const phoneErr = validateSAPhone(phoneRaw);
      if (phoneErr) { showFieldError(document.getElementById('signup-phone'), phoneErr); throw new Error('validation'); }
      const pwdErr = validatePassword(password);
      if (pwdErr) { showFieldError(document.getElementById('signup-password'), pwdErr); throw new Error('validation'); }
      if (password !== confirm) { showFieldError(document.getElementById('signup-confirm'), 'Passwords do not match.'); throw new Error('validation'); }
      if (!terms) { showFieldError(document.getElementById('signup-terms'), 'You must accept the terms.'); throw new Error('validation'); }

      const data = await api('/auth/register.php', {
        full_name: fullName,
        email,
        password,
        phone_number: normalizeSAPhone(phoneRaw),
      });

      // Registration created an unverified account. Move to OTP screen.
      state.otpEmail = email;
      document.getElementById('otp-email').value = email;
      document.getElementById('otp-email-display').textContent = email;
      document.getElementById('otp-title').textContent = 'Verify your email';
      document.getElementById('otp-subtitle').textContent = 'A 6-digit code has been sent to ' + email + '. Enter it below.';
      clearOtpInputs();
      disableOtpResend();

      // The backend already mailed a verification link on register; we ALSO kick
      // off the OTP flow so the user can verify via code on this screen.
      await sendOtpCode();

      showToast('signup', {
        type: 'success',
        message: 'Account created. Please verify your email with the code sent to ' + email + '.',
      });
      setScreen('otp');
    } catch (err) {
      if (err.message === 'validation') {
        setLoading(btns.signup, false);
        return;
      }
      if (err.status === 409) {
        showFieldError(document.getElementById('signup-email'), err.message || 'An account with this email already exists.');
      }
      showToast('signup', { type: 'error', message: err.message || 'Sign up failed. Please try again.' });
      setLoading(btns.signup, false);
    }
  }

  async function sendOtpCode() {
    clearToast('otp');
    disableOtpResend();
    try {
      await api('/auth/send-email-otp.php', { email: state.otpEmail });
      startOtpCountdown();
      showToast('otp', { type: 'info', message: 'Verification code sent.' });
    } catch (err) {
      showToast('otp', { type: 'error', message: err.message || 'Could not send code. Please try again.' });
      enableOtpResend();
    }
  }

  async function handleForgot(e) {
    e.preventDefault();
    clearFormErrors(forms.forgot);
    clearToast('forgot');
    setLoading(btns.forgot, true);

    try {
      const email = document.getElementById('forgot-email').value.trim().toLowerCase();
      if (!email) { showFieldError(document.getElementById('forgot-email'), 'Email is required.'); throw new Error('validation'); }
      if (!isEmail(email)) { showFieldError(document.getElementById('forgot-email'), 'Please enter a valid email address.'); throw new Error('validation'); }

      await api('/auth/forgot_password.php', { email });
      // Generic message always — never reveal account existence.
      showToast('forgot', {
        type: 'success',
        message: 'If an account exists for that email, a password reset link has been sent.',
      });
      forms.forgot.reset();
    } catch (err) {
      if (err.message === 'validation') {
        setLoading(btns.forgot, false);
        return;
      }
      showToast('forgot', { type: 'error', message: err.message || 'Could not send reset link. Please try again.' });
      setLoading(btns.forgot, false);
    }
  }

  async function handleOtpVerify(e) {
    e.preventDefault();
    clearFormErrors(forms.otp);
    clearToast('otp');

    const code = getOtpCode();
    if (!code || code.length !== 6) {
      showToast('otp', { type: 'error', message: 'Please enter the 6-digit code.' });
      return;
    }

    setLoading(btns.otpVerify, true);

    try {
      const data = await api('/auth/verify-email-otp.php', { email: state.otpEmail, code });
      stopOtpCountdown();
      showToast('otp', { type: 'success', message: data.message || 'Email verified successfully.' });
      clearOtpInputs();
      setTimeout(() => {
        showToast('login', { type: 'success', message: 'Email verified. Please sign in.' });
        setScreen('login');
      }, 800);
    } catch (err) {
      if (err.status === 429) {
        showToast('otp', { type: 'error', message: 'Too many attempts. Please try again later.' });
      } else {
        showToast('otp', { type: 'error', message: err.message || 'Invalid or expired code.' });
      }
      setLoading(btns.otpVerify, false);
    }
  }

  async function handleResendOtp(e) {
    e && e.preventDefault();
    if (btns.resendOtp.disabled) return;
    await sendOtpCode();
  }

  async function handleReset(e) {
    e.preventDefault();
    clearFormErrors(forms.reset);
    clearToast('reset');
    setLoading(btns.reset, true);

    try {
      const token = document.getElementById('reset-token').value;
      const password = document.getElementById('reset-password').value;
      const confirm = document.getElementById('reset-confirm').value;
      if (!token) throw new Error('Missing reset token.');
      const pwdErr = validatePassword(password);
      if (pwdErr) { showFieldError(document.getElementById('reset-password'), pwdErr); throw new Error('validation'); }
      if (password !== confirm) { showFieldError(document.getElementById('reset-confirm'), 'Passwords do not match.'); throw new Error('validation'); }

      await api('/auth/reset_password.php', { token, password });
      showToast('reset', { type: 'success', message: 'Password updated successfully. You can now log in.' });
      setTimeout(() => setScreen('login'), 800);
    } catch (err) {
      if (err.message === 'validation') {
        setLoading(btns.reset, false);
        return;
      }
      showToast('reset', { type: 'error', message: err.message || 'Password could not be updated. Please try again.' });
      setLoading(btns.reset, false);
    }
  }

  async function handleLogout(e) {
    e && e.preventDefault();
    setLoading(btns.logout, true);
    try {
      await api('/auth/logout.php', {}, { method: 'POST', auth: true });
    } catch (err) {
      // Fail closed: clear local session regardless so the user is signed out.
    } finally {
      clearSession();
      setLoading(btns.logout, false);
      setScreen('login');
    }
  }

  // --------------------------------------------------------------------------
  // Event wiring
  // --------------------------------------------------------------------------
  function wire() {
    // Navigation links
    const nav = [
      ['link-to-signup', 'signup'],
      ['link-to-login', 'login'],
      ['link-to-login-from-forgot', 'login'],
      ['link-to-login-from-otp', 'login'],
      ['link-to-login-from-reset', 'login'],
      ['link-change-email', 'login'], // use a different email to sign in / sign up again
    ];
    nav.forEach(([id, target]) => {
      const el = document.getElementById(id);
      if (el) el.addEventListener('click', (e) => { e.preventDefault(); setScreen(target); });
    });

    // Forgot link on login screen goes to forgot screen
    const linkForgot = document.getElementById('link-forgot');
    if (linkForgot) linkForgot.addEventListener('click', (e) => { e.preventDefault(); setScreen('forgot'); });

    // Forms
    forms.login.addEventListener('submit', handleLogin);
    forms.signup.addEventListener('submit', handleSignup);
    forms.forgot.addEventListener('submit', handleForgot);
    forms.otp.addEventListener('submit', handleOtpVerify);
    forms.reset.addEventListener('submit', handleReset);

    // OTP resend
    btns.resendOtp.addEventListener('click', handleResendOtp);

    // Logout
    btns.logout.addEventListener('click', handleLogout);

    // Password toggles
    setupToggle('toggle-login-password', 'login-password');
    setupToggle('toggle-signup-password', 'signup-password');
    setupToggle('toggle-reset-password', 'reset-password');

    // Social sign-in (only if configured — disabled by default per spec)
    btns.google.addEventListener('click', () => showToast('login', { type: 'info', message: 'Google sign-in is not configured.' }));
    btns.apple.addEventListener('click', () => showToast('login', { type: 'info', message: 'Apple sign-in is not configured.' }));
  }

  // --------------------------------------------------------------------------
  // Init
  // --------------------------------------------------------------------------
  function init() {
    setupOtpInputs();
    wire();

    // If a valid session already exists, go straight to logged-in state.
    if (hasValidSession()) {
      const user = getStoredUser();
      const userNameEl = document.getElementById('loggedin-user');
      const roleEl = document.getElementById('loggedin-role');
      if (user) {
        if (userNameEl) userNameEl.textContent = 'Hello, ' + (user.full_name || user.email || 'there') + '.';
        if (roleEl) roleEl.textContent = (user.role || 'tenant') + ' account • session active.';
      }
      setScreen('loggedin');
      return;
    }

    // Handle password-reset / verification links opened from email.
    const params = new URLSearchParams(window.location.search);
    const token = params.get('reset-token') || params.get('token');
    if (token) {
      document.getElementById('reset-token').value = token;
      setScreen('reset');
      return;
    }

    setScreen('login');
  }

  // Kick off once DOM is ready.
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

})();
