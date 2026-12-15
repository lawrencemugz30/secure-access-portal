// ============================================================
// SecureAccess — Core Application Logic (Supabase Backend)
// ============================================================

// Security features variables
const MAX_ATTEMPTS = 3;
const LOCKOUT_DURATION_MS = 30000; // 30 seconds
const EMAILJS_PUBLIC_KEY = 'id2yfpc1uelL7vOlc';
const EMAILJS_SERVICE_ID = 'service_606dg5m';
const EMAILJS_TEMPLATE_ID = 'template_0gvwdgi';

// State variables
const CAPTCHA_IMAGES = [
  { src: 'pic/captcha/captcha-1.png', code: 'V4XBG' },
  { src: 'pic/captcha/captcha-2.png', code: 'K7M3P' },
  { src: 'pic/captcha/captcha-3.png', code: 'R9W2E' },
  { src: 'pic/captcha/captcha-4.png', code: 'H6N8T' },
  { src: 'pic/captcha/captcha-5.png', code: 'D3Y5Q' },
  { src: 'pic/captcha/captcha-6.png', code: 'B8F4Z' },
  { src: 'pic/captcha/captcha-7.png', code: 'P2J9C' },
  { src: 'pic/captcha/captcha-8.png', code: 'M5A7X' }
];
let currentCaptchaAnswer = '';
let lastCaptchaIndex = -1;
let pendingProfile = null;       // Stores profile during 2FA
let recoveryOTP = null;          // Stores the 4-digit OTP for recovery
let recoveryTargetUser = null;   // Stores the user being recovered
let showAllLogs = false;         // Controls log display limit in Admin Dashboard
let analyticsChartInstance = null;// Stores Chart.js instance
let registerOTP = null;          // Stores the 4-digit OTP for new registrations
let registerPendingUser = null;  // Stores the user data before verification
let profileUpdateOTP = null;     // OTP for updating Gmail in profile
let profilePendingUpdate = null; // Pending profile data during Gmail verification
let adminCachedUsers = [];      // Cache of all users for filtering
let adminCachedLogs = [];       // Cache of all logs for filtering
let currentTheme = localStorage.getItem('vAppTheme') || 'dark'; // Theme state
let currentLogFilter = 'all';   // Active log tab filter
let isRedirecting = false;      // Tracks pending navigation in init()
let alertTimeout = null;        // Prevents overlapping alert auto-clear timers

function initMobileMenu(profile) {
  const menuUserName = document.getElementById('menu-user-name');
  if (menuUserName && profile) {
    menuUserName.textContent = profile.username;
  }
}
window.initMobileMenu = initMobileMenu;

// ============================================================
// 1. INITIALIZATION & ROUTE PROTECTION
// ============================================================
async function init() {
  isRedirecting = false;
  try {
    // Initialize EmailJS with your Public Key
    if (typeof emailjs !== 'undefined') {
      emailjs.init(EMAILJS_PUBLIC_KEY);
    } else {
      console.warn('EmailJS library not loaded.');
    }

    const path = window.location.pathname;
    const page = path.split('/').pop() || 'index.html';

    const { data: { session } } = await supabaseClient.auth.getSession();
    const tfaPending = sessionStorage.getItem('tfa_pending');

    // Cross-page notification handler
    if (sessionStorage.getItem('showProfileUpdateNotif') === 'true') {
      sessionStorage.removeItem('showProfileUpdateNotif');
      setTimeout(() => {
        showAlert('<i class="fa-solid fa-circle-check"></i> Profile Updated!', 'success');
      }, 100);
    }

    // Protect User Dashboard
    if (page === 'user.html') {
      if (!session || tfaPending === 'true') return redirect('login.html');

      const { data: profile } = await supabaseClient.from('profiles')
        .select('*').eq('id', session.user.id).single();

      if (!profile) return redirect('login.html');
      if (profile.role === 'admin') return redirect('admin.html');
      if (profile.role !== 'user') return redirect('login.html');

      document.getElementById('profile-username').textContent = profile.username;
      initMobileMenu(profile);

      // Load Avatar
      if (profile.avatar) {
        const avatarEl = document.getElementById('user-display-avatar');
        if (avatarEl) {
          avatarEl.src = profile.avatar;
          avatarEl.classList.remove('d-none');
        }
      }

      // Load extended profile info
      const nameEl = document.getElementById('profile-name');
      const contactEl = document.getElementById('profile-contact');
      if (profile.first_name && nameEl && contactEl) {
        nameEl.textContent = `${profile.first_name} ${profile.last_name || ''}`.trim();
        contactEl.innerHTML = `
          <div style="margin-bottom: 4px;"><i class="fa-solid fa-envelope" style="color:var(--text-secondary); width:20px;"></i> ${escapeHTML(profile.gmail) || 'N/A'}</div>
          <div style="margin-bottom: 4px;"><i class="fa-solid fa-phone" style="color:var(--text-secondary); width:20px;"></i> ${escapeHTML(profile.contact_number) || 'N/A'}</div>
          <div><i class="fa-solid fa-location-dot" style="color:var(--text-secondary); width:20px;"></i> ${escapeHTML(profile.address) || 'N/A'}</div>
        `;
      }
    }

    // Protect Admin Dashboard
    if (page === 'admin.html') {
      if (!session || tfaPending === 'true') return redirect('login.html');

      const { data: profile } = await supabaseClient.from('profiles')
        .select('*').eq('id', session.user.id).single();

      if (!profile || profile.role !== 'admin') return redirect('user.html');

      initMobileMenu(profile);
      initAdminDelegatedEvents();
      await loadAdminData();

      const addUserForm = document.getElementById('add-user-form');
      if (addUserForm) addUserForm.addEventListener('submit', handleAddUser);

      // Load Avatar
      if (profile.avatar) {
        const avatarEl = document.getElementById('user-display-avatar');
        if (avatarEl) {
          avatarEl.src = profile.avatar;
          avatarEl.classList.remove('d-none');
        }
      }
    }

    // Protect Profile Page
    if (page === 'profile.html') {
      if (!session || tfaPending === 'true') return redirect('login.html');
      await setupProfileEvents();
    }

    // Prevent logged-in users from seeing login/register
    if (page === 'login.html' || page === 'register.html') {
      // If user has pending 2FA but refreshed the page, sign them out
      if (session && tfaPending === 'true') {
        await supabaseClient.auth.signOut();
        sessionStorage.removeItem('tfa_pending');
      } else if (session) {
        const { data: profile } = await supabaseClient.from('profiles')
          .select('role').eq('id', session.user.id).single();
        if (profile) {
          return redirect(profile.role === 'admin' ? 'admin.html' : 'user.html');
        }
      }
      if (page === 'login.html') setupLoginEvents();
      if (page === 'register.html') setupRegisterEvents();
    }
  } catch (err) {
    console.error('Initialization error:', err);
    showAlert('Unable to initialize session. Please check your connection and refresh.', 'error');
  } finally {
    initPasswordToggles();
    applySavedTheme();
    initGlobalKeyListeners();
    if (!isRedirecting) {
      document.body.classList.remove('auth-loading');
    }
  }
}

function initPasswordToggles() {
  const toggles = document.querySelectorAll('.password-toggle');
  toggles.forEach(toggle => {
    // Prevent multiple listeners if init is called multiple times
    if (toggle.dataset.listener === 'true') return;

    toggle.addEventListener('click', function() {
      const targetId = this.dataset.target;
      const input = document.getElementById(targetId);
      if (!input) return;

      if (input.type === 'password') {
        input.type = 'text';
        this.classList.remove('fa-eye');
        this.classList.add('fa-eye-slash');
      } else {
        input.type = 'password';
        this.classList.remove('fa-eye-slash');
        this.classList.add('fa-eye');
      }
    });
    toggle.dataset.listener = 'true';
  });
}

function initGlobalKeyListeners() {
  if (document.body.dataset.globalKeys === 'true') return;
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    closeUserProfile();
    const links = document.querySelector('.nav-links.active');
    if (links) toggleMobileMenu();
  });
  document.body.dataset.globalKeys = 'true';
}

// ============================================================
// 1.5 THEME & SEARCH LOGIC
// ============================================================
function applySavedTheme() {
  document.body.classList.toggle('light-theme', currentTheme === 'light');
  updateThemeIcon();
}

function toggleTheme() {
  currentTheme = currentTheme === 'dark' ? 'light' : 'dark';
  localStorage.setItem('vAppTheme', currentTheme);
  document.body.classList.toggle('light-theme', currentTheme === 'light');
  updateThemeIcon();

  // Refresh chart colors when toggling theme on Admin Dashboard
  if (analyticsChartInstance) {
    applyAdminFilters();
  }
}

function updateThemeIcon() {
  const icons = document.querySelectorAll('.theme-toggle i');
  icons.forEach(icon => {
    icon.className = currentTheme === 'dark' ? 'fa-solid fa-moon' : 'fa-solid fa-sun';
  });
}

function escapeHTML(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Helper for safely highlighting query match text in tables
function highlightText(text, query) {
  if (text === null || text === undefined) return '';
  const textStr = String(text);
  if (!query) return escapeHTML(textStr);
  const escapedQuery = query.replace(/[-\/\\^$*+?.()|[\]{}]/g, '\\$&');
  const regex = new RegExp(`(${escapedQuery})`, 'gi');
  return textStr
    .split(regex)
    .map((part, i) => (i % 2 === 1 ? `<mark class="search-highlight">${escapeHTML(part)}</mark>` : escapeHTML(part)))
    .join('');
}

// Log Filter Tab state controller
window.setLogFilter = function(filter) {
  currentLogFilter = filter;
  
  const tabs = document.querySelectorAll('#log-filter-tabs .filter-tab');
  tabs.forEach(tab => {
    const onclickAttr = tab.getAttribute('onclick') || '';
    if (onclickAttr.includes(`'${filter}'`)) {
      tab.classList.add('active');
    } else {
      tab.classList.remove('active');
    }
  });

  applyAdminFilters();
};

// Password Strength Checklist Helper
function updatePasswordChecklist(password, containerId) {
  const container = document.getElementById(containerId);
  if (!container) return;

  const lengthReq = container.querySelector('.req-length');
  const upperReq = container.querySelector('.req-upper');
  const lowerReq = container.querySelector('.req-lower');
  const numberReq = container.querySelector('.req-number');

  const lengthValid = password.length >= 8;
  const upperValid = /[A-Z]/.test(password);
  const lowerValid = /[a-z]/.test(password);
  const numberValid = /[0-9]/.test(password);

  const toggleReq = (el, isValid) => {
    if (!el) return;
    const icon = el.querySelector('i');
    if (isValid) {
      el.classList.add('valid');
      el.classList.remove('invalid');
      if (icon) icon.className = 'fa-solid fa-circle-check';
    } else {
      el.classList.remove('valid');
      if (password.length > 0) {
        el.classList.add('invalid');
      } else {
        el.classList.remove('invalid');
      }
      if (icon) icon.className = 'fa-solid fa-circle-xmark';
    }
  };

  toggleReq(lengthReq, lengthValid);
  toggleReq(upperReq, upperValid);
  toggleReq(lowerReq, lowerValid);
  toggleReq(numberReq, numberValid);
}

let searchDebounceTimeout = null;
function applyAdminFilters() {
  const searchEl = document.getElementById('admin-search');
  const q = (searchEl ? searchEl.value : '').toLowerCase().trim();

  const filteredUsers = adminCachedUsers.filter(u =>
    (u.username || '').toLowerCase().includes(q) ||
    (u.role || '').toLowerCase().includes(q)
  );

  const filteredLogs = adminCachedLogs.filter(l =>
    (l.username || '').toLowerCase().includes(q) ||
    (l.status || '').toLowerCase().includes(q)
  );

  renderAdminTables(filteredUsers, filteredLogs);
}

function handleAdminSearch() {
  clearTimeout(searchDebounceTimeout);
  searchDebounceTimeout = setTimeout(applyAdminFilters, 150);
}

function toggleMobileMenu() {
  const links = document.querySelector('.nav-links');
  const menuBtn = document.querySelector('.mobile-menu-btn');
  const icon = menuBtn ? menuBtn.querySelector('i') : null;

  if (links) {
    let backdrop = document.querySelector('.mobile-menu-backdrop');
    if (!backdrop) {
      backdrop = document.createElement('div');
      backdrop.className = 'mobile-menu-backdrop';
      backdrop.addEventListener('click', () => {
        if (links.classList.contains('active')) toggleMobileMenu();
      });
      document.body.appendChild(backdrop);
    }

    const isOpen = links.classList.toggle('active');
    backdrop.classList.toggle('active', isOpen);
    if (menuBtn) {
      menuBtn.setAttribute('aria-expanded', String(isOpen));
    }

    // Toggle close icon
    if (icon) {
      if (isOpen) {
        icon.classList.remove('fa-bars');
        icon.classList.add('fa-xmark');
      } else {
        icon.classList.remove('fa-xmark');
        icon.classList.add('fa-bars');
      }
    }
  }
}

function redirect(url) {
  isRedirecting = true;
  window.location.href = url;
}

async function goBackToDashboard() {
  const { data: { session } } = await supabaseClient.auth.getSession();
  if (!session) return redirect('login.html');

  const { data: profile } = await supabaseClient.from('profiles')
    .select('role').eq('id', session.user.id).single();

  if (!profile) return redirect('login.html');
  redirect(profile.role === 'admin' ? 'admin.html' : 'user.html');
}

// ============================================================
// 2. HELPER FUNCTIONS
// ============================================================
async function logActivity(username, status) {
  try {
    await supabaseClient.from('activity_logs').insert({
      username: username,
      status: status
    });
  } catch (err) {
    console.error('Log activity error:', err);
  }
}

function showAlert(message, type = 'error') {
  const container = document.getElementById('alert-container');
  if (!container) return;

  // Detach from glass-card (whose backdrop-filter/transform traps position:fixed)
  if (document.body && container.parentElement !== document.body) {
    document.body.appendChild(container);
  }

  clearTimeout(alertTimeout);
  container.innerHTML = `<div class="alert alert-${type}">${message}</div>`;

  // Scroll back to top on errors/warnings so the user sees the alert and top form context
  if ((type === 'error' || type === 'warning') && typeof window.scrollTo === 'function' && window.scrollY > 40) {
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  // clear after 5s unless it's a lockout
  if (!message.includes("Locked out") && !message.includes("Too many")) {
    alertTimeout = setTimeout(() => { container.innerHTML = ''; }, 5000);
  }
}

function sendEmailOTP(recipientEmail, otp) {
  if (typeof emailjs === 'undefined') {
    return Promise.reject({ status: 0, text: 'Email service script failed to load. Please refresh the page.' });
  }
  return emailjs.send(
    EMAILJS_SERVICE_ID,
    EMAILJS_TEMPLATE_ID,
    { user_email: recipientEmail, otp: otp },
    EMAILJS_PUBLIC_KEY
  );
}

function formatEmailJSError(err) {
  const rawText = err && err.text ? String(err.text).trim() : '';
  const status = err && err.status ? err.status : 0;
  const lower = rawText.toLowerCase();

  if (status === 412 || lower.includes('invalid grant') || lower.includes('insufficient authentication')) {
    return 'EmailJS Gmail authorization expired. Please reconnect your Gmail service in the EmailJS dashboard.';
  }
  if (status === 429 || lower.includes('quota') || lower.includes('limit')) {
    return 'EmailJS sending limit reached. Check your EmailJS quota or try again later.';
  }
  if (rawText && rawText !== 'Network Error') {
    return `Failed to send verification email (${status || 'Error'}): ${escapeHTML(rawText)}`;
  }
  return 'Failed to send verification email. Check your internet connection or disable ad blockers for EmailJS.';
}

function validatePasswordStrength(password) {
  // Min 8 chars, 1 uppercase, 1 lowercase, 1 number (special characters allowed)
  const regex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/;
  return regex.test(password);
}

function bindPasswordMeter({ inputId, confirmId, meterId, labelId, checklistId, matchMsgId }) {
  const passInput = document.getElementById(inputId);
  const confirmInput = document.getElementById(confirmId);
  const meter = document.getElementById(meterId);
  const label = document.getElementById(labelId);
  const matchMsg = document.getElementById(matchMsgId);

  const checkMatch = () => {
    if (!passInput || !confirmInput || !matchMsg) return;
    if (!confirmInput.value) {
      matchMsg.textContent = '';
      return;
    }
    if (passInput.value === confirmInput.value) {
      matchMsg.textContent = 'Passwords match';
      matchMsg.className = 'match-text match-success';
    } else {
      matchMsg.textContent = 'Passwords do not match';
      matchMsg.className = 'match-text match-error';
    }
  };

  if (passInput && meter && label) {
    passInput.addEventListener('input', function() {
      const val = this.value;
      let score = 0;
      if (val.length >= 8) score += 25;
      if (/[A-Z]/.test(val)) score += 25;
      if (/[a-z]/.test(val)) score += 25;
      if (/[0-9]/.test(val)) score += 25;

      meter.style.width = score + '%';

      if (score === 0) {
        meter.style.background = 'transparent';
        label.textContent = 'Too short';
        label.style.color = 'var(--text-secondary)';
      } else if (score <= 25) {
        meter.style.background = 'var(--danger-color)';
        label.textContent = 'Weak';
        label.style.color = 'var(--danger-color)';
      } else if (score <= 50) {
        meter.style.background = 'var(--warning-color)';
        label.textContent = 'Fair';
        label.style.color = 'var(--warning-color)';
      } else if (score <= 75) {
        meter.style.background = '#3b82f6';
        label.textContent = 'Good';
        label.style.color = '#3b82f6';
      } else {
        meter.style.background = 'var(--success-color)';
        label.textContent = 'Strong';
        label.style.color = 'var(--success-color)';
      }

      updatePasswordChecklist(val, checklistId);
      checkMatch();
    });
  }

  if (confirmInput) {
    confirmInput.addEventListener('input', checkMatch);
  }
}

// ============================================================
// 3. LOGIN LOGIC
// ============================================================
function generateCaptcha() {
  if (!CAPTCHA_IMAGES.length) return;
  let nextIdx = Math.floor(Math.random() * CAPTCHA_IMAGES.length);
  if (CAPTCHA_IMAGES.length > 1 && nextIdx === lastCaptchaIndex) {
    nextIdx = (nextIdx + 1) % CAPTCHA_IMAGES.length;
  }
  lastCaptchaIndex = nextIdx;
  const item = CAPTCHA_IMAGES[nextIdx];
  currentCaptchaAnswer = item.code;

  const img = document.getElementById('captcha-image');
  if (img) img.src = item.src;
  const input = document.getElementById('captcha-input');
  if (input) input.value = '';
}

function setupLoginEvents() {
  generateCaptcha();

  const loginForm = document.getElementById('login-form');
  const tfaForm = document.getElementById('tfa-form');

  if (loginForm) {
    loginForm.addEventListener('submit', handleLoginStep1);
    checkLockoutState();
  }
  if (tfaForm) {
    tfaForm.addEventListener('submit', handleLoginStep2);
  }

  // Recovery Listeners
  const recStep1 = document.getElementById('recovery-step-1');
  if (recStep1) recStep1.addEventListener('submit', handleRecoveryEmailSubmit);

  const recStep2 = document.getElementById('recovery-step-2');
  if (recStep2) recStep2.addEventListener('submit', handleRecoveryStep2Verify);

  const recStep3 = document.getElementById('recovery-step-3');
  if (recStep3) recStep3.addEventListener('submit', handleRecoveryStep3Final);

  // Recovery Password Strength & Match Listeners
  bindPasswordMeter({
    inputId: 'new-password-input',
    confirmId: 'recovery-confirm-password',
    meterId: 'recovery-strength-bar',
    labelId: 'recovery-strength-label',
    checklistId: 'recovery-password-requirements',
    matchMsgId: 'recovery-match-msg'
  });
}

function checkLockoutState() {
  const lockoutUntil = localStorage.getItem('lockoutUntil');
  if (lockoutUntil) {
    const now = new Date().getTime();
    const until = parseInt(lockoutUntil);
    const btn = document.getElementById('btn-login');

    if (now < until) {
      if (btn) btn.disabled = true;
      const remains = Math.ceil((until - now) / 1000);
      showAlert(`Too many failed attempts. Locked out for ${remains}s.`, 'error');
      setTimeout(checkLockoutState, 1000);
    } else {
      localStorage.removeItem('lockoutUntil');
      localStorage.setItem('loginAttempts', '0');
      if (btn) btn.disabled = false;
      document.getElementById('alert-container').innerHTML = '';
    }
  }
}

async function handleLoginStep1(e) {
  e.preventDefault();

  // Guard against submitting while locked out
  const lockoutUntil = localStorage.getItem('lockoutUntil');
  if (lockoutUntil && new Date().getTime() < parseInt(lockoutUntil)) return;

  const uName = document.getElementById('username').value.trim();
  const uPass = document.getElementById('password').value;
  const cInput = document.getElementById('captcha-input').value.trim();

  // Input Validation
  if (!uName || !uPass || !cInput) {
    return showAlert('All fields including Security Check are required.', 'warning');
  }

  // Captcha Validation
  if (cInput.toUpperCase() !== currentCaptchaAnswer) {
    generateCaptcha();
    return showAlert('Incorrect Security Check code. Try again.', 'error');
  }

  // Disable button during async operations
  const btn = document.getElementById('btn-login');
  if (btn) btn.disabled = true;

  try {
    // Step 1: Look up the email by username
    const { data: userData, error: lookupError } = await supabaseClient
      .rpc('get_user_by_username', { p_username: uName });

    if (lookupError || !userData || userData.length === 0) {
      // Username not found
      await handleFailedLogin(uName);
      return;
    }

    const userEmail = userData[0].user_email;

    // Step 2: Authenticate with Supabase Auth
    const { data: signInData, error: signInError } = await supabaseClient.auth.signInWithPassword({
      email: userEmail,
      password: uPass
    });

    if (signInError) {
      // Wrong password
      await handleFailedLogin(uName);
      return;
    }

    // Step 3: Credentials valid — fetch profile for 2FA
    const { data: profile, error: profileError } = await supabaseClient
      .from('profiles')
      .select('*')
      .eq('id', signInData.user.id)
      .single();

    if (profileError || !profile) {
      console.error('Profile fetch error:', profileError);
      await supabaseClient.auth.signOut();
      const msg = profileError ? profileError.message : 'Profile row missing in database.';
      return showAlert(`Profile Error: ${msg}`, 'error');
    }

    // Mark as pending 2FA (session exists but 2FA not completed)
    sessionStorage.setItem('tfa_pending', 'true');
    pendingProfile = profile;

    // Show 2FA form
    document.getElementById('login-form').classList.add('d-none');
    document.getElementById('tfa-form').classList.remove('d-none');
    document.getElementById('tfa-question').textContent = profile.tfa_question;

    // Reset attempts
    localStorage.setItem('loginAttempts', '0');
    showAlert('Credentials verified. Complete 2FA.', 'success');
  } catch (err) {
    console.error('Login error:', err);
    showAlert('An unexpected error occurred. Please try again.', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function handleFailedLogin(uName) {
  let attempts = parseInt(localStorage.getItem('loginAttempts') || '0') + 1;
  localStorage.setItem('loginAttempts', attempts.toString());
  await logActivity(uName, 'Failed Login');
  generateCaptcha();

  const btn = document.getElementById('btn-login');

  if (attempts >= MAX_ATTEMPTS) {
    const lockTime = new Date().getTime() + LOCKOUT_DURATION_MS;
    localStorage.setItem('lockoutUntil', lockTime.toString());
    if (btn) btn.disabled = false; // re-enable so checkLockoutState can manage it
    checkLockoutState();
  } else {
    showAlert(`Invalid credentials. Attempts remaining: ${MAX_ATTEMPTS - attempts}`, 'error');
    if (btn) btn.disabled = false;
  }
}

async function handleLoginStep2(e) {
  e.preventDefault();
  const answer = document.getElementById('tfa-answer').value.trim().toLowerCase();

  if (!answer) {
    return showAlert('Please provide an answer.', 'warning');
  }

  if (answer === pendingProfile.tfa_answer.toLowerCase()) {
    // 2FA Success — complete login
    sessionStorage.removeItem('tfa_pending');
    await logActivity(pendingProfile.username, 'Successful Login');

    // Role-based Redirect
    redirect(pendingProfile.role === 'admin' ? 'admin.html' : 'user.html');
  } else {
    showAlert('Incorrect 2FA answer.', 'error');
    await logActivity(pendingProfile.username, 'Failed 2FA');
  }
}

async function cancel2FA() {
  pendingProfile = null;
  await supabaseClient.auth.signOut();
  sessionStorage.removeItem('tfa_pending');

  document.getElementById('tfa-form').classList.add('d-none');
  const lf = document.getElementById('login-form');
  lf.classList.remove('d-none');
  lf.reset();
  generateCaptcha();
  document.getElementById('alert-container').innerHTML = '';
}

async function logout() {
  await supabaseClient.auth.signOut();
  sessionStorage.removeItem('tfa_pending');
  redirect('login.html');
}

// ============================================================
// 4. PASSWORD RECOVERY LOGIC
// ============================================================
function toggleRecovery(show) {
  const loginForm = document.getElementById('login-form');
  const recoveryContainer = document.getElementById('recovery-container');
  const alertContainer = document.getElementById('alert-container');

  if (alertContainer) alertContainer.innerHTML = '';

  if (show) {
    loginForm.classList.add('d-none');
    recoveryContainer.classList.remove('d-none');
    showRecoveryStep(1);
  } else {
    loginForm.classList.remove('d-none');
    recoveryContainer.classList.add('d-none');
    generateCaptcha();
  }
}

function showRecoveryStep(step) {
  document.getElementById('recovery-step-1').classList.add('d-none');
  document.getElementById('recovery-step-2').classList.add('d-none');
  document.getElementById('recovery-step-3').classList.add('d-none');
  document.getElementById(`recovery-step-${step}`).classList.remove('d-none');
}

async function handleRecoveryEmailSubmit(e) {
  e.preventDefault();
  const email = document.getElementById('recovery-email').value.trim().toLowerCase();

  // Check if user exists with this gmail via Supabase RPC
  const { data: userData, error } = await supabaseClient
    .rpc('check_user_by_email', { p_email: email });

  if (error || !userData || userData.length === 0) {
    return showAlert('No account found with that Gmail address.', 'error');
  }

  // Store recovery target (includes username, auth email, and user_id)
  recoveryTargetUser = userData[0];

  // Generate 4-digit OTP
  recoveryOTP = Math.floor(1000 + Math.random() * 9000).toString();

  const btn = document.getElementById('btn-send-otp');
  btn.disabled = true;
  btn.textContent = 'Sending...';

  // Send Email via EmailJS
  sendEmailOTP(email, recoveryOTP)
  .then(() => {
    showAlert('Verification code sent to your Gmail!', 'success');
    showRecoveryStep(2);
    logActivity(recoveryTargetUser.username, 'OTP Sent for Recovery');
  })
  .catch((err) => {
    console.error('EmailJS Error:', err);
    showAlert(formatEmailJSError(err), 'error');
  })
  .finally(() => {
    btn.disabled = false;
    btn.textContent = 'Send Verification Code';
  });
}

function handleRecoveryStep2Verify(e) {
  e.preventDefault();
  const input = document.getElementById('recovery-otp-input').value.trim();

  if (input === recoveryOTP) {
    showAlert('Code verified! Set your new password.', 'success');
    showRecoveryStep(3);
  } else {
    showAlert('Invalid verification code.', 'error');
  }
}

async function handleRecoveryStep3Final(e) {
  e.preventDefault();
  const newPass = document.getElementById('new-password-input').value;
  const confirmPass = document.getElementById('recovery-confirm-password').value;

  if (!validatePasswordStrength(newPass)) {
    return showAlert('Password must be at least 8 chars, contain 1 UPPER, 1 lower, and 1 number.', 'error');
  }

  if (newPass !== confirmPass) {
    return showAlert('Passwords do not match. Please confirm your new password.', 'error');
  }

  // Reset password via Supabase RPC
  const { error } = await supabaseClient.rpc('reset_password_for_user', {
    p_user_id: recoveryTargetUser.user_id,
    p_new_password: newPass
  });

  if (error) {
    console.error('Password reset error:', error);
    return showAlert('Error resetting password. Please try again.', 'error');
  }

  showAlert('Password reset successful! You can now login.', 'success');
  await logActivity(recoveryTargetUser.username, 'Password Reset via OTP');

  setTimeout(() => {
    toggleRecovery(false);
  }, 2000);
}

// ============================================================
// 5. ADMIN FUNCTIONALITIES
// ============================================================
function initAdminDelegatedEvents() {
  const modal = document.getElementById('user-profile-modal');
  if (modal && modal.dataset.listener !== 'true') {
    modal.addEventListener('click', (e) => {
      if (e.target === modal) closeUserProfile();
    });
    modal.dataset.listener = 'true';
  }

  ['admins-table', 'users-table', 'logs-table'].forEach(tableId => {
    const table = document.getElementById(tableId);
    if (!table || table.dataset.listener === 'true') return;

    table.addEventListener('click', (e) => {
      const profileLink = e.target.closest('.js-view-profile');
      if (profileLink) {
        e.preventDefault();
        viewUserProfile(profileLink.dataset.username);
        return;
      }

      const deleteBtn = e.target.closest('.js-delete-user');
      if (deleteBtn) {
        deleteUser(deleteBtn.dataset.userId);
      }
    });
    table.dataset.listener = 'true';
  });
}

async function loadAdminData() {
  // Fetch all profiles from Supabase
  const { data: users, error: usersError } = await supabaseClient
    .from('profiles')
    .select('*');

  // Fetch all activity logs from Supabase
  const { data: logs, error: logsError } = await supabaseClient
    .from('activity_logs')
    .select('*')
    .order('created_at', { ascending: false });

  if (usersError) {
    console.error('Error loading users:', usersError);
    showAlert('Error loading user data.', 'error');
    return;
  }
  if (logsError) {
    console.error('Error loading logs:', logsError);
    showAlert('Error loading activity logs.', 'warning');
  }

  // Cache for searching
  adminCachedUsers = users || [];
  adminCachedLogs = logs || [];

  applyAdminFilters();
}

function renderAdminTables(users, logs) {
  const aTbody = document.querySelector('#admins-table tbody');
  const uTbody = document.querySelector('#users-table tbody');
  const lTbody = document.querySelector('#logs-table tbody');

  const searchInput = document.getElementById('admin-search');
  const query = searchInput ? searchInput.value.trim() : '';

  const adminRows = [];
  const userRows = [];

  (users || []).forEach(u => {
    const badge = u.role === 'admin' ? 'badge-admin' : 'badge-user';
    const roleClass = u.role === 'admin' ? 'log-link-admin' : 'log-link-user';

    const displayUsername = highlightText(u.username, query);
    const displayRole = highlightText((u.role || '').toUpperCase(), query);
    const safeUsername = escapeHTML(u.username);
    const safeId = escapeHTML(u.id);

    const rowHTML = `
      <tr>
        <td><a href="#" class="${roleClass} js-view-profile" data-username="${safeUsername}">${displayUsername}</a></td>
        <td><span class="badge ${badge}">${displayRole}</span></td>
        <td>
          <button type="button" class="btn btn-danger-outline js-delete-user" data-user-id="${safeId}" style="padding: 0.3rem 0.6rem; font-size: 0.8rem;">Delete</button>
        </td>
      </tr>
    `;

    if (u.role === 'admin') {
      adminRows.push(rowHTML);
    } else if (u.role === 'user') {
      userRows.push(rowHTML);
    }
  });

  // Update overall KPI summary cards from cached totals
  const kpiUsersEl = document.getElementById('kpi-total-users');
  const kpiAdminsEl = document.getElementById('kpi-total-admins');
  const kpiSuccessEl = document.getElementById('kpi-success-logins');
  const kpiFailedEl = document.getElementById('kpi-failed-attempts');

  if (kpiUsersEl) kpiUsersEl.textContent = adminCachedUsers.filter(u => u.role === 'user').length;
  if (kpiAdminsEl) kpiAdminsEl.textContent = adminCachedUsers.filter(u => u.role === 'admin').length;
  if (kpiSuccessEl) kpiSuccessEl.textContent = adminCachedLogs.filter(l => (l.status || '').includes('Successful Login')).length;
  if (kpiFailedEl) kpiFailedEl.textContent = adminCachedLogs.filter(l => (l.status || '').toLowerCase().includes('failed')).length;

  const adminsCountEl = document.getElementById('admins-count');
  const usersCountEl = document.getElementById('users-count');
  if (adminsCountEl) adminsCountEl.textContent = adminRows.length;
  if (usersCountEl) usersCountEl.textContent = userRows.length;

  if (aTbody) {
    aTbody.innerHTML = adminRows.length > 0
      ? adminRows.join('')
      : '<tr><td colspan="3" class="text-center">No administrators found.</td></tr>';
  }
  if (uTbody) {
    uTbody.innerHTML = userRows.length > 0
      ? userRows.join('')
      : '<tr><td colspan="3" class="text-center">No standard users found.</td></tr>';
  }

  // Filter logs by currentLogFilter tab
  let logsFilteredByTab = logs || [];
  if (currentLogFilter === 'success') {
    logsFilteredByTab = logsFilteredByTab.filter(l => {
      const s = (l.status || '').toLowerCase();
      return s.includes('success') || s.includes('register') || s.includes('verify') || s.includes('update');
    });
  } else if (currentLogFilter === 'failed') {
    logsFilteredByTab = logsFilteredByTab.filter(l =>
      (l.status || '').toLowerCase().includes('failed')
    );
  } else if (currentLogFilter === 'otp') {
    logsFilteredByTab = logsFilteredByTab.filter(l => {
      const s = (l.status || '').toLowerCase();
      return s.includes('otp') || s.includes('recovery') || s.includes('reset');
    });
  }

  // Populate Logs
  const safeLogs = logsFilteredByTab;
  if (lTbody) {
    const footer = document.getElementById('log-history-footer');
    const toggleBtn = document.getElementById('btn-toggle-logs');

    if (safeLogs.length === 0) {
      lTbody.innerHTML = '<tr><td colspan="3" class="text-center">No logs available.</td></tr>';
      if (footer) footer.style.display = 'none';
    } else {
      const logsToShow = showAllLogs ? safeLogs : safeLogs.slice(0, 50);

      const logRows = logsToShow.map(l => {
        const badge = (l.status || '').includes('Success') ? 'badge-success' : 'badge-failed';
        const logUser = (users || []).find(u => u.username === l.username);
        const roleClass = logUser && logUser.role === 'admin' ? 'log-link-admin' : 'log-link-user';
        const timeStr = escapeHTML(new Date(l.created_at).toLocaleString());

        const displayLogUser = highlightText(l.username, query);
        const displayLogStatus = highlightText(l.status, query);
        const safeLogUser = escapeHTML(l.username);

        return `
          <tr>
            <td style="font-size:0.85rem; color:var(--text-secondary);">${timeStr}</td>
            <td><a href="#" class="${roleClass} js-view-profile" data-username="${safeLogUser}">${displayLogUser}</a></td>
            <td><span class="badge ${badge}">${displayLogStatus}</span></td>
          </tr>
        `;
      });

      lTbody.innerHTML = logRows.join('');

      if (footer && toggleBtn) {
        if (safeLogs.length > 50) {
          footer.style.display = 'block';
          toggleBtn.textContent = showAllLogs ? 'Show Less (Latest 50)' : `View All History (${safeLogs.length} entries)`;
        } else {
          footer.style.display = 'none';
        }
      }
    }
  }

  // Render Analytics Graph
  renderAnalytics(safeLogs);
}

function renderAnalytics(logs) {
  const ctx = document.getElementById('analyticsChart');
  if (!ctx) return;

  if (!logs || logs.length === 0) {
    if (analyticsChartInstance) {
      analyticsChartInstance.destroy();
      analyticsChartInstance = null;
    }
    return;
  }

  const aggregatedData = {};

  logs.forEach(l => {
    const d = new Date(l.created_at);
    if (isNaN(d.getTime())) return;
    const dateKey = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
    if (!aggregatedData[dateKey]) {
      aggregatedData[dateKey] = { label: d.toLocaleDateString(), success: 0, failed: 0 };
    }
    if ((l.status || '').includes('Success')) aggregatedData[dateKey].success += 1;
    if ((l.status || '').includes('Failed')) aggregatedData[dateKey].failed += 1;
  });

  // Sort ISO date keys chronologically (oldest to newest left to right)
  const sortedKeys = Object.keys(aggregatedData).sort().slice(-7);

  const labels = sortedKeys.map(k => aggregatedData[k].label);
  const successData = sortedKeys.map(k => aggregatedData[k].success);
  const failedData = sortedKeys.map(k => aggregatedData[k].failed);

  if (analyticsChartInstance) {
    analyticsChartInstance.destroy();
    analyticsChartInstance = null;
  }

  const isLight = currentTheme === 'light';
  const legendColor = isLight ? '#1e293b' : '#f8fafc';
  const tickColor = isLight ? '#475569' : '#94a3b8';
  const gridColor = isLight ? 'rgba(15, 23, 42, 0.08)' : 'rgba(255, 255, 255, 0.05)';

  analyticsChartInstance = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: labels,
      datasets: [
        {
          label: 'Successful',
          data: successData,
          backgroundColor: 'rgba(16, 185, 129, 0.7)',
          borderColor: '#10b981',
          borderWidth: 1,
          borderRadius: 4
        },
        {
          label: 'Failed',
          data: failedData,
          backgroundColor: 'rgba(239, 68, 68, 0.7)',
          borderColor: '#ef4444',
          borderWidth: 1,
          borderRadius: 4
        }
      ]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { labels: { color: legendColor, font: { family: 'Inter', size: 11 } } }
      },
      scales: {
        x: { ticks: { color: tickColor }, grid: { display: false } },
        y: {
          beginAtZero: true,
          ticks: { color: tickColor, stepSize: 1 },
          grid: { color: gridColor }
        }
      }
    }
  });
}

function toggleViewAllLogs() {
  showAllLogs = !showAllLogs;
  applyAdminFilters();
}

async function viewUserProfile(username) {
  const { data: profiles, error } = await supabaseClient
    .from('profiles')
    .select('*')
    .eq('username', username);

  if (error || !profiles || profiles.length === 0) {
    return showAlert('User details not found. They may have been deleted.', 'warning');
  }

  const u = profiles[0];

  // Set Profile Avatar
  const modalAvatar = document.getElementById('modal-avatar');
  if (modalAvatar) {
    // Falls back to a default high-quality person icon if no avatar exists
    modalAvatar.src = u.avatar || 'https://ui-avatars.com/api/?name=' + encodeURIComponent(u.username) + '&background=6366f1&color=fff&size=200';
  }

  document.getElementById('modal-username').textContent = u.username;
  document.getElementById('modal-role').innerHTML = `<span class="badge ${u.role === 'admin' ? 'badge-admin' : 'badge-user'}">${u.role.toUpperCase()}</span>`;

  const fName = u.first_name || '';
  const lName = u.last_name || '';
  const fullName = fName || lName ? `${fName} ${lName}` : 'Not provided yet';
  document.getElementById('modal-fullname').textContent = fullName;

  const contactEl = document.getElementById('modal-contact');
  if (u.gmail || u.contact_number || u.address) {
    contactEl.innerHTML = `
      <div style="margin-bottom: 4px;"><i class="fa-solid fa-envelope" style="width:20px;"></i> ${escapeHTML(u.gmail) || 'N/A'}</div>
      <div style="margin-bottom: 4px;"><i class="fa-solid fa-phone" style="width:20px;"></i> ${escapeHTML(u.contact_number) || 'N/A'}</div>
      <div><i class="fa-solid fa-location-dot" style="width:20px;"></i> ${escapeHTML(u.address) || 'N/A'}</div>
    `;
  } else {
    contactEl.textContent = 'Not provided yet';
  }

  // Security Credentials
  document.getElementById('modal-tfa-q').textContent = u.tfa_question || 'Not set';
  const tfaAInput = document.getElementById('modal-tfa-a');
  if (tfaAInput) {
    tfaAInput.value = u.tfa_answer || '';
    tfaAInput.type = 'password'; // Re-mask in case it was left shown
  }

  const modal = document.getElementById('user-profile-modal');
  if (modal) modal.classList.add('active');
}

function closeUserProfile() {
  const modal = document.getElementById('user-profile-modal');
  if (modal) modal.classList.remove('active');
}

async function clearAllLogs() {
  if (!confirm("Are you sure you want to PERMANENTLY delete all activity logs? This cannot be undone.")) return;

  const { error } = await supabaseClient
    .from('activity_logs')
    .delete()
    .gte('id', 0);

  if (error) {
    console.error('Clear logs error:', error);
    showAlert('Error clearing logs: ' + error.message, 'error');
    return;
  }

  showAllLogs = false;
  showAlert('All activity logs have been cleared.', 'success');
  await loadAdminData();
}

async function deleteUser(id) {
  if (!confirm("Are you sure you want to delete this user?")) return;

  const { error } = await supabaseClient.rpc('delete_user_completely', { p_user_id: id });

  if (error) {
    console.error('Delete user error:', error);
    showAlert('Error deleting user: ' + error.message, 'error');
    return;
  }

  showAlert('User deleted successfully.', 'success');
  await loadAdminData();
}

async function handleAddUser(e) {
  e.preventDefault();
  const uName = document.getElementById('new-username').value.trim();
  const uPass = document.getElementById('new-password').value;
  const role = document.getElementById('new-role').value;
  const tfaQ = document.getElementById('new-tfa-q').value;
  const tfaA = document.getElementById('new-tfa-a').value.trim();

  if (!uName || !uPass || !tfaQ || !tfaA) return showAlert('All fields required.', 'error');

  if (!validatePasswordStrength(uPass)) {
    return showAlert('Password must be at least 8 chars, contain 1 UPPER, 1 lower, and 1 number.', 'error');
  }

  // Check if username already exists
  const { data: taken } = await supabaseClient.rpc('check_registration_unique', {
    p_username: uName,
    p_gmail: '',
    p_number: ''
  });

  if (taken && taken.some(t => t.field === 'username')) {
    return showAlert('Username already exists.', 'error');
  }

  // Save admin session before creating user
  const { data: { session: adminSession } } = await supabaseClient.auth.getSession();

  // Create user via signUp (trigger auto-creates profile)
  const { error } = await supabaseClient.auth.signUp({
    email: `${uName}.admin@secureaccess.local`,
    password: uPass,
    options: {
      data: {
        username: uName,
        role: role,
        tfa_question: tfaQ,
        tfa_answer: tfaA,
        avatar: 'pic/claire.jpg'
      }
    }
  });

  // Restore admin session immediately
  if (adminSession) {
    await supabaseClient.auth.setSession({
      access_token: adminSession.access_token,
      refresh_token: adminSession.refresh_token
    });
  }

  if (error) {
    return showAlert('Error creating user: ' + error.message, 'error');
  }

  showAlert('User created successfully.', 'success');
  document.getElementById('add-user-form').reset();
  await loadAdminData();
}

// ============================================================
// 6. REGISTRATION LOGIC
// ============================================================
function setupRegisterEvents() {
  const regForm = document.getElementById('register-form');
  if (regForm) {
    regForm.addEventListener('submit', handleRegister);

    const verifyForm = document.getElementById('register-verify-form');
    if (verifyForm) {
      verifyForm.addEventListener('submit', handleRegisterVerify);
    }

    bindPasswordMeter({
      inputId: 'reg-password',
      confirmId: 'reg-confirm-password',
      meterId: 'strength-bar',
      labelId: 'strength-label',
      checklistId: 'register-password-requirements',
      matchMsgId: 'reg-match-msg'
    });

    setupRegisterGmailCheck();
  }
}

function setupRegisterGmailCheck() {
  const gmailInput = document.getElementById('reg-gmail');
  const statusEl = document.getElementById('reg-gmail-status');
  if (!gmailInput || !statusEl) return;

  let debounceTimer = null;
  let checkSeq = 0;

  const setStatus = (html, stateClass) => {
    statusEl.innerHTML = html;
    statusEl.className = stateClass ? `match-text ${stateClass}` : 'match-text';
  };

  const runCheck = async (showInvalidFormat) => {
    const raw = gmailInput.value.trim();
    const normalized = raw.toLowerCase();

    if (!raw) {
      checkSeq += 1;
      setStatus('', '');
      return;
    }

    const isValidGmail = /^[^\s@]+@gmail\.com$/.test(normalized);
    if (!isValidGmail) {
      checkSeq += 1;
      if (showInvalidFormat || (raw.includes('@') && !'@gmail.com'.startsWith(normalized.slice(normalized.indexOf('@'))))) {
        setStatus('<i class="fa-solid fa-circle-exclamation"></i> Please enter a valid @gmail.com address.', 'match-error');
      } else {
        setStatus('', '');
      }
      return;
    }

    const mySeq = ++checkSeq;
    setStatus('<i class="fa-solid fa-spinner fa-spin"></i> Checking Gmail availability...', 'match-checking');

    try {
      const { data: taken, error } = await supabaseClient.rpc('check_registration_unique', {
        p_username: '',
        p_gmail: normalized,
        p_number: ''
      });

      if (mySeq !== checkSeq || gmailInput.value.trim().toLowerCase() !== normalized) return;

      if (error) {
        setStatus('', '');
        return;
      }

      if (taken && taken.some(t => t.field === 'gmail')) {
        setStatus('<i class="fa-solid fa-circle-xmark"></i> This Gmail address is already taken.', 'match-error');
      } else {
        setStatus('<i class="fa-solid fa-circle-check"></i> Gmail address is available.', 'match-success');
      }
    } catch (_) {
      if (mySeq === checkSeq) setStatus('', '');
    }
  };

  gmailInput.addEventListener('input', () => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => runCheck(false), 350);
  });

  gmailInput.addEventListener('blur', () => {
    clearTimeout(debounceTimer);
    runCheck(true);
  });
}

async function handleRegister(e) {
  e.preventDefault();

  const fName = document.getElementById('reg-firstname').value.trim();
  const lName = document.getElementById('reg-lastname').value.trim();
  const number = document.getElementById('reg-number').value.trim();
  const address = document.getElementById('reg-address').value.trim();
  const gmail = document.getElementById('reg-gmail').value.trim();

  const uName = document.getElementById('reg-username').value.trim();
  const uPass = document.getElementById('reg-password').value;
  const uConfirmPass = document.getElementById('reg-confirm-password').value;
  const tfaQ = document.getElementById('reg-tfa-q').value;
  const tfaA = document.getElementById('reg-tfa-a').value.trim();

  if (!fName || !lName || !number || !address || !gmail || !uName || !uPass || !uConfirmPass || !tfaQ || !tfaA) {
    return showAlert('All fields are required.', 'warning');
  }

  // Check if passwords match
  if (uPass !== uConfirmPass) {
    return showAlert('Passwords do not match.', 'error');
  }

  // Validate Gmail
  if (!gmail.toLowerCase().endsWith('@gmail.com')) {
    return showAlert('Please provide a valid @gmail.com address.', 'error');
  }

  // Validate Password Complexity
  if (!validatePasswordStrength(uPass)) {
    return showAlert('Password must be at least 8 chars, contain 1 UPPER, 1 lower, and 1 number.', 'error');
  }

  // Check uniqueness via Supabase RPC
  const { data: taken, error: checkError } = await supabaseClient.rpc('check_registration_unique', {
    p_username: uName,
    p_gmail: gmail.toLowerCase(),
    p_number: number
  });

  if (checkError) {
    console.error('Uniqueness check error:', checkError);
    return showAlert('Error checking availability. Please try again.', 'error');
  }

  if (taken && taken.length > 0) {
    if (taken.some(t => t.field === 'username')) {
      return showAlert('Username is already taken. Please choose another.', 'error');
    }
    if (taken.some(t => t.field === 'gmail')) {
      return showAlert('This Gmail address is already registered.', 'error');
    }
    if (taken.some(t => t.field === 'number')) {
      return showAlert('This Contact Number is already registered.', 'error');
    }
  }

  // Store pending registration data (used after OTP verification)
  registerPendingUser = {
    email: gmail.toLowerCase(),
    password: uPass,
    metadata: {
      username: uName,
      role: 'user',
      first_name: fName,
      last_name: lName,
      contact_number: number,
      address: address,
      gmail: gmail.toLowerCase(),
      avatar: 'pic/claire.jpg',
      tfa_question: tfaQ,
      tfa_answer: tfaA
    }
  };

  // Trigger EmailJS OTP
  registerOTP = Math.floor(1000 + Math.random() * 9000).toString();

  const btnSubmit = document.getElementById('btn-register-submit');
  if (btnSubmit) {
    btnSubmit.disabled = true;
    btnSubmit.textContent = 'Sending code...';
  }

  sendEmailOTP(registerPendingUser.email, registerOTP)
  .then(() => {
    showAlert('Verification code sent to your Gmail!', 'success');
    document.getElementById('register-form').classList.add('d-none');
    document.getElementById('register-verify-form').classList.remove('d-none');
    document.getElementById('verify-email-display').textContent = registerPendingUser.email;
  })
  .catch((err) => {
    console.error('EmailJS Error:', err);
    showAlert(formatEmailJSError(err), 'error');
  })
  .finally(() => {
    if (btnSubmit) {
      btnSubmit.disabled = false;
      btnSubmit.textContent = 'Register Account';
    }
  });
}

async function handleRegisterVerify(e) {
  e.preventDefault();
  const input = document.getElementById('reg-verify-otp').value.trim();

  if (input === registerOTP) {
    // Create the account in Supabase Auth (trigger auto-creates profile)
    const { data, error } = await supabaseClient.auth.signUp({
      email: registerPendingUser.email,
      password: registerPendingUser.password,
      options: {
        data: registerPendingUser.metadata
      }
    });

    if (error) {
      if (error.message.toLowerCase().includes('already registered')) {
        return showAlert('This Gmail is already in our system. If you didn\'t finish your registration, please check your email for a confirmation link or try Logging In.', 'error');
      }
      return showAlert('Error creating account: ' + error.message, 'error');
    }

    // Log activity before signing out the newly created session
    await logActivity(registerPendingUser.metadata.username, 'Registered New Account');

    // Sign out the new user (they should log in properly with 2FA)
    await supabaseClient.auth.signOut();

    showAlert('Verification successful! Account created. Redirecting...', 'success');

    setTimeout(() => {
      redirect('login.html');
    }, 2000);
  } else {
    showAlert('Invalid verification code.', 'error');
  }
}

function cancelRegistration() {
  registerOTP = null;
  registerPendingUser = null;
  document.getElementById('register-verify-form').classList.add('d-none');
  const rf = document.getElementById('register-form');
  rf.classList.remove('d-none');
  rf.reset();
  const gmailStatus = document.getElementById('reg-gmail-status');
  if (gmailStatus) {
    gmailStatus.innerHTML = '';
    gmailStatus.className = 'match-text';
  }
  const alertCont = document.getElementById('alert-container');
  if (alertCont) alertCont.innerHTML = '';
}

// Fire init on DOM load
document.addEventListener('DOMContentLoaded', init);

// ============================================================
// 7. PROFILE EDITING LOGIC
// ============================================================
async function setupProfileEvents() {
  const { data: { session } } = await supabaseClient.auth.getSession();
  if (!session) return redirect('login.html');

  const { data: profile, error } = await supabaseClient
    .from('profiles')
    .select('*')
    .eq('id', session.user.id)
    .single();

  if (error || !profile) return;

  initMobileMenu(profile);

  document.getElementById('edit-username').value = profile.username;
  document.getElementById('edit-firstname').value = profile.first_name || '';
  document.getElementById('edit-lastname').value = profile.last_name || '';
  document.getElementById('edit-number').value = profile.contact_number || '';
  document.getElementById('edit-address').value = profile.address || '';
  document.getElementById('edit-gmail').value = profile.gmail || '';
  document.getElementById('edit-tfa-q').value = profile.tfa_question || 'What is your favorite color?';
  document.getElementById('edit-tfa-a').value = profile.tfa_answer || '';

  if (profile.avatar) {
    document.getElementById('edit-avatar').value = profile.avatar;
  }

  // Setup Avatar Click Listeners
  const avatarOptions = document.querySelectorAll('.avatar-option');
  if (avatarOptions.length > 0) {
    const currentVal = document.getElementById('edit-avatar').value;

    avatarOptions.forEach(opt => {
      // Pre-select
      if (opt.dataset.url === currentVal) {
        opt.classList.add('selected');
      }

      opt.addEventListener('click', function () {
        avatarOptions.forEach(o => o.classList.remove('selected'));
        this.classList.add('selected');
        document.getElementById('edit-avatar').value = this.dataset.url;
      });
    });
  }

  const pForm = document.getElementById('profile-form');
  if (pForm) {
    pForm.addEventListener('submit', handleProfileUpdate);

    const pvForm = document.getElementById('profile-verify-form');
    if (pvForm) pvForm.addEventListener('submit', handleProfileUpdateVerify);

    bindPasswordMeter({
      inputId: 'edit-password',
      confirmId: 'edit-confirm-password',
      meterId: 'strength-bar',
      labelId: 'strength-label',
      checklistId: 'profile-password-requirements',
      matchMsgId: 'edit-match-msg'
    });
  }
}

async function handleProfileUpdate(e) {
  e.preventDefault();

  const { data: { session } } = await supabaseClient.auth.getSession();
  if (!session) return;

  const fName = document.getElementById('edit-firstname').value.trim();
  const lName = document.getElementById('edit-lastname').value.trim();
  const number = document.getElementById('edit-number').value.trim();
  const address = document.getElementById('edit-address').value.trim();
  const gmail = document.getElementById('edit-gmail').value.trim();
  
  // Security fields
  const newPass = document.getElementById('edit-password').value;
  const confirmPass = document.getElementById('edit-confirm-password').value;
  const tfaQ = document.getElementById('edit-tfa-q').value;
  const tfaA = document.getElementById('edit-tfa-a').value.trim();

  if (!fName || !lName || !number || !address || !gmail || !tfaQ || !tfaA) {
    return showAlert('All profile and security recovery fields are required.', 'warning');
  }

  // Get current profile first to compare Gmail
  const { data: currentProfile, error: fetchError } = await supabaseClient
    .from('profiles')
    .select('gmail, role, username')
    .eq('id', session.user.id)
    .single();

  if (fetchError || !currentProfile) {
    return showAlert('Error fetching profile data.', 'error');
  }

  // Validate Gmail format
  const newGmailNormalized = gmail.toLowerCase();
  if (!newGmailNormalized.endsWith('@gmail.com')) {
    return showAlert('Please provide a valid @gmail.com address.', 'error');
  }

  // Check uniqueness across other accounts
  const { data: taken } = await supabaseClient.rpc('check_profile_unique_for_update', {
    p_gmail: gmail.toLowerCase(),
    p_number: number,
    p_current_user_id: session.user.id
  });

  if (taken && taken.length > 0) {
    if (taken.some(t => t.field === 'gmail')) {
      return showAlert('This Gmail address is already used by another account.', 'error');
    }
    if (taken.some(t => t.field === 'number')) {
      return showAlert('This Contact Number is already used by another account.', 'error');
    }
  }

  // Validate password upfront (only applied after Gmail OTP if Gmail changed)
  if (newPass) {
    if (newPass !== confirmPass) {
      return showAlert('New passwords do not match.', 'error');
    }
    if (!validatePasswordStrength(newPass)) {
      return showAlert('New password must be at least 8 chars, contain 1 UPPER, 1 lower, and 1 number.', 'error');
    }
  }

  const selectedAvatar = document.getElementById('edit-avatar').value;

  const updateData = {
    first_name: fName,
    last_name: lName,
    contact_number: number,
    address: address,
    gmail: newGmailNormalized,
    tfa_question: tfaQ,
    tfa_answer: tfaA
  };

  if (selectedAvatar) {
    updateData.avatar = selectedAvatar;
  }

  // Check if Gmail changed to trigger OTP before applying any changes
  if (newGmailNormalized !== (currentProfile.gmail || '').toLowerCase()) {
    profileUpdateOTP = Math.floor(1000 + Math.random() * 9000).toString();
    profilePendingUpdate = {
      userId: session.user.id,
      updateData,
      newPassword: newPass || null,
      passwordChanged: Boolean(newPass),
      username: currentProfile.username,
      role: currentProfile.role,
      oldEmail: currentProfile.gmail,
      newEmail: newGmailNormalized
    };

    // Show loading on button
    const btn = e.target.querySelector('button[type="submit"]');
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Sending code...';
    }

    // Send OTP to NEW Gmail
    sendEmailOTP(newGmailNormalized, profileUpdateOTP)
    .then(() => {
      showAlert('Verification code sent to your NEW Gmail!', 'success');
      document.getElementById('profile-form').classList.add('d-none');
      document.getElementById('profile-verify-form').classList.remove('d-none');
      document.getElementById('verify-new-gmail-display').textContent = newGmailNormalized;
    })
    .catch((err) => {
      console.error('EmailJS Error:', err);
      showAlert(formatEmailJSError(err), 'error');
    })
    .finally(() => {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Save All Changes';
      }
    });
    return; // Stop here, wait for verification
  }

  // NO GMAIL CHANGE - Apply password update (if requested) and database update
  let passwordChanged = false;
  if (newPass) {
    const { error: authError } = await supabaseClient.auth.updateUser({ password: newPass });
    if (authError) {
      return showAlert('Error updating password: ' + authError.message, 'error');
    }
    passwordChanged = true;
  }

  const logMsg = passwordChanged ? 'Changed Password & Updated Profile' : 'Updated Profile';

  const { error: updateError } = await supabaseClient
    .from('profiles')
    .update(updateData)
    .eq('id', session.user.id);

  if (updateError) {
    console.error('Profile update error:', updateError);
    return showAlert('Error updating profile: ' + updateError.message, 'error');
  }

  sessionStorage.setItem('showProfileUpdateNotif', 'true');
  await logActivity(currentProfile.username, logMsg);
  redirect(currentProfile.role === 'admin' ? 'admin.html' : 'user.html');
}

async function handleProfileUpdateVerify(e) {
  e.preventDefault();
  const inputCode = document.getElementById('profile-verify-otp').value.trim();

  if (inputCode === profileUpdateOTP && profilePendingUpdate) {
    const { userId, updateData, newPassword, username, role, newEmail, passwordChanged } = profilePendingUpdate;

    // 1. Update password if requested (now that OTP is verified)
    if (newPassword) {
      const { error: passError } = await supabaseClient.auth.updateUser({ password: newPassword });
      if (passError) return showAlert('Error updating password: ' + passError.message, 'error');
    }

    // 2. Update Gmail and profile in profiles table by user ID
    const { error: dbError } = await supabaseClient
      .from('profiles')
      .update(updateData)
      .eq('id', userId);

    if (dbError) return showAlert('Error updating database: ' + dbError.message, 'error');

    // 3. Update Email in Auth (Supabase Auth)
    const { error: authError } = await supabaseClient.auth.updateUser({ email: newEmail });
    
    // Note: This might trigger a separate Supabase confirmation email
    if (authError) {
      console.warn('Auth email update note:', authError.message);
      // We still proceed since the profile table is updated
    }

    sessionStorage.setItem('showProfileUpdateNotif', 'true');
    const logMsg = passwordChanged ? 'Changed Password & Verified New Gmail' : 'Verified New Gmail & Updated Profile';
    await logActivity(username, logMsg);
    
    showAlert('Profile and Gmail updated successfully!', 'success');
    setTimeout(() => {
      redirect(role === 'admin' ? 'admin.html' : 'user.html');
    }, 1500);
  } else {
    showAlert('Invalid verification code.', 'error');
  }
}

function cancelProfileUpdate() {
  profileUpdateOTP = null;
  profilePendingUpdate = null;
  const otpInput = document.getElementById('profile-verify-otp');
  if (otpInput) otpInput.value = '';
  document.getElementById('profile-verify-form').classList.add('d-none');
  document.getElementById('profile-form').classList.remove('d-none');
  const alertCont = document.getElementById('alert-container');
  if (alertCont) alertCont.innerHTML = '';
}
