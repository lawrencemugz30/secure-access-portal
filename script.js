// ============================================================
// SecureAccess — Core Application Logic (Supabase Backend)
// ============================================================

// Security features variables
const MAX_ATTEMPTS = 3;
const LOCKOUT_DURATION_MS = 30000; // 30 seconds

// State variables
let currentCaptchaAnswer = 0;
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

// ============================================================
// 1. INITIALIZATION & ROUTE PROTECTION
// ============================================================
async function init() {
  // Initialize EmailJS with your Public Key
  if (typeof emailjs !== 'undefined') {
    emailjs.init("JjGuhJKPkkFe5lUXq");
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
    
    // Updated: Populate Mobile Menu Header
    const menuUserName = document.getElementById('menu-user-name');
    if (menuUserName) menuUserName.textContent = profile.username;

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
      nameEl.textContent = `${profile.first_name} ${profile.last_name || ''}`;
      contactEl.innerHTML = `
        <div style="margin-bottom: 4px;"><i class="fa-solid fa-envelope" style="color:var(--text-secondary); width:20px;"></i> ${profile.gmail || 'N/A'}</div>
        <div style="margin-bottom: 4px;"><i class="fa-solid fa-phone" style="color:var(--text-secondary); width:20px;"></i> ${profile.contact_number || 'N/A'}</div>
        <div><i class="fa-solid fa-location-dot" style="color:var(--text-secondary); width:20px;"></i> ${profile.address || 'N/A'}</div>
      `;
    }
  }
  window.initMobileMenu = (profile) => {
    const menuUserName = document.getElementById('menu-user-name');
    if (menuUserName && profile) {
      menuUserName.textContent = profile.username;
    }
  };

  // Protect Admin Dashboard
  if (page === 'admin.html') {
    if (!session || tfaPending === 'true') return redirect('login.html');

    const { data: profile } = await supabaseClient.from('profiles')
      .select('*').eq('id', session.user.id).single();

    if (!profile || profile.role !== 'admin') return redirect('user.html');
    
    initMobileMenu(profile);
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

  // Handle Profile Page
  if (page === 'profile.html') {
    if (!session) return redirect('login.html');
    const { data: profile } = await supabaseClient.from('profiles')
      .select('*').eq('id', session.user.id).single();
    if (profile) initMobileMenu(profile);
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

  // Profile Route
  if (page === 'profile.html') {
    if (!session || tfaPending === 'true') return redirect('login.html');
    await setupProfileEvents();
  }

  // Initialize all password toggles globally
  initPasswordToggles();
  applySavedTheme();

  // Hide loading spinner and reveal body
  document.body.classList.remove('auth-loading');
}

function initPasswordToggles() {
  const toggles = document.querySelectorAll('.password-toggle');
  toggles.forEach(toggle => {
    // Prevent multiple listeners if init is called multiple times
    if (toggle.dataset.listener === 'true') return;
    
    toggle.addEventListener('click', function() {
      const targetId = this.dataset.target;
      const input = document.getElementById(targetId);
      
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
}

function updateThemeIcon() {
  const icon = document.querySelector('#theme-toggle i');
  if (icon) {
    icon.className = currentTheme === 'dark' ? 'fa-solid fa-moon' : 'fa-solid fa-sun';
  }
}

// Helper for highlighting query match text in tables
function highlightText(text, query) {
  if (!text) return '';
  const textStr = text.toString();
  if (!query) return textStr;
  const escapedQuery = query.replace(/[-\/\\^$*+?.()|[\]{}]/g, '\\$&');
  const regex = new RegExp(`(${escapedQuery})`, 'gi');
  return textStr.replace(regex, '<mark class="search-highlight">$1</mark>');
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

  const searchEl = document.getElementById('admin-search');
  handleAdminSearch(searchEl ? searchEl.value : '');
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
function handleAdminSearch(query) {
  clearTimeout(searchDebounceTimeout);
  searchDebounceTimeout = setTimeout(() => {
    const q = query.toLowerCase().trim();
    
    // Filter Users & Admins
    const filteredUsers = adminCachedUsers.filter(u => 
      u.username.toLowerCase().includes(q) || 
      u.role.toLowerCase().includes(q)
    );

    // Filter Logs
    const filteredLogs = adminCachedLogs.filter(l => 
      l.username.toLowerCase().includes(q) || 
      l.status.toLowerCase().includes(q)
    );

    renderAdminTables(filteredUsers, filteredLogs);
  }, 150);
}

function toggleMobileMenu() {
  const links = document.querySelector('.nav-links');
  const icon = document.querySelector('.mobile-menu-btn i');
  
  if (links) {
    links.classList.toggle('active');
    
    // Toggle close icon
    if (icon) {
      if (links.classList.contains('active')) {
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
  container.innerHTML = `<div class="alert alert-${type}">${message}</div>`;
  // clear after 5s unless it's a lockout
  if (!message.includes("Locked out") && !message.includes("Too many")) {
    setTimeout(() => { container.innerHTML = ''; }, 5000);
  }
}

function validatePasswordStrength(password) {
  // Min 8 chars, 1 uppercase, 1 lowercase, 1 number
  const regex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[a-zA-Z\d]{8,}$/;
  return regex.test(password);
}

// ============================================================
// 3. LOGIN LOGIC
// ============================================================
function generateCaptcha() {
  const num1 = Math.floor(Math.random() * 10) + 1;
  const num2 = Math.floor(Math.random() * 10) + 1;
  currentCaptchaAnswer = num1 + num2;
  const display = document.getElementById('captcha-display');
  if (display) display.textContent = `${num1} + ${num2} = ?`;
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
  const recoveryPassInput = document.getElementById('new-password-input');
  const recoveryMeter = document.getElementById('recovery-strength-bar');
  const recoveryLabel = document.getElementById('recovery-strength-label');
  const recoveryConfirmInput = document.getElementById('recovery-confirm-password');
  const recoveryMatchMsg = document.getElementById('recovery-match-msg');

  if (recoveryPassInput && recoveryMeter && recoveryLabel) {
    recoveryPassInput.addEventListener('input', function() {
      const val = this.value;
      let score = 0;
      if (val.length >= 8) score += 25;
      if (/[A-Z]/.test(val)) score += 25;
      if (/[a-z]/.test(val)) score += 25;
      if (/[0-9]/.test(val)) score += 25;

      recoveryMeter.style.width = score + '%';

      if (score === 0) {
        recoveryMeter.style.background = 'transparent';
        recoveryLabel.textContent = 'Too short';
        recoveryLabel.style.color = 'var(--text-secondary)';
      } else if (score <= 25) {
        recoveryMeter.style.background = 'var(--danger-color)';
        recoveryLabel.textContent = 'Weak';
        recoveryLabel.style.color = 'var(--danger-color)';
      } else if (score <= 50) {
        recoveryMeter.style.background = 'var(--warning-color)';
        recoveryLabel.textContent = 'Fair';
        recoveryLabel.style.color = 'var(--warning-color)';
      } else if (score <= 75) {
        recoveryMeter.style.background = '#3b82f6';
        recoveryLabel.textContent = 'Good';
        recoveryLabel.style.color = '#3b82f6';
      } else {
        recoveryMeter.style.background = 'var(--success-color)';
        recoveryLabel.textContent = 'Strong';
        recoveryLabel.style.color = 'var(--success-color)';
      }

      updatePasswordChecklist(val, 'recovery-password-requirements');

      // Also re-check match if confirm has value
      if (recoveryConfirmInput && recoveryConfirmInput.value) {
        checkRecoveryMatch();
      }
    });
  }

  function checkRecoveryMatch() {
    if (!recoveryConfirmInput || !recoveryMatchMsg) return;
    if (!recoveryConfirmInput.value) {
      recoveryMatchMsg.textContent = '';
      return;
    }
    if (recoveryPassInput.value === recoveryConfirmInput.value) {
      recoveryMatchMsg.textContent = 'Passwords match';
      recoveryMatchMsg.className = 'match-text match-success';
    } else {
      recoveryMatchMsg.textContent = 'Passwords do not match';
      recoveryMatchMsg.className = 'match-text match-error';
    }
  }

  if (recoveryConfirmInput) {
    recoveryConfirmInput.addEventListener('input', checkRecoveryMatch);
  }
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
  const cInput = parseInt(document.getElementById('captcha-input').value);

  // Input Validation
  if (!uName || !uPass || isNaN(cInput)) {
    return showAlert('All fields including Security Check are required.', 'warning');
  }

  // Captcha Validation
  if (cInput !== currentCaptchaAnswer) {
    generateCaptcha();
    return showAlert('Incorrect Math calculation. Try again.', 'error');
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
  if (typeof emailjs === 'undefined') {
    btn.disabled = false;
    btn.textContent = 'Send Verification Code';
    return showAlert('Email service is unavailable. Please refresh the page.', 'error');
  }

  emailjs.send("service_mez6msc", "template_09jclhp", {
    user_email: email,
    otp: recoveryOTP
  })
  .then(() => {
    showAlert('Verification code sent to your Gmail!', 'success');
    showRecoveryStep(2);
    logActivity(recoveryTargetUser.username, 'OTP Sent for Recovery');
  })
  .catch((err) => {
    console.error('EmailJS Error:', err);
    showAlert('Failed to send email. Check your connection or EmailJS limits.', 'error');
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

  // Cache for searching
  adminCachedUsers = users || [];
  adminCachedLogs = logs || [];

  renderAdminTables(adminCachedUsers, adminCachedLogs);
}

function renderAdminTables(users, logs) {
  const aTbody = document.querySelector('#admins-table tbody');
  const uTbody = document.querySelector('#users-table tbody');
  const lTbody = document.querySelector('#logs-table tbody');

  // Clear previous entries
  if (aTbody) aTbody.innerHTML = '';
  if (uTbody) uTbody.innerHTML = '';

  const searchInput = document.getElementById('admin-search');
  const query = searchInput ? searchInput.value.trim() : '';

  // Populate Tables
  (users || []).forEach(u => {
    const badge = u.role === 'admin' ? 'badge-admin' : 'badge-user';
    const roleClass = u.role === 'admin' ? 'log-link-admin' : 'log-link-user';
    
    const displayUsername = highlightText(u.username, query);
    const displayRole = highlightText(u.role.toUpperCase(), query);

    const rowHTML = `
      <tr>
        <td><a href="javascript:void(0)" onclick="viewUserProfile('${u.username}')" class="${roleClass}">${displayUsername}</a></td>
        <td><span class="badge ${badge}">${displayRole}</span></td>
        <td>
          <button class="btn btn-danger-outline" style="padding: 0.3rem 0.6rem; font-size: 0.8rem;" onclick="deleteUser('${u.id}')">Delete</button>
        </td>
      </tr>
    `;

    if (u.role === 'admin' && aTbody) {
      aTbody.innerHTML += rowHTML;
    } else if (u.role === 'user' && uTbody) {
      uTbody.innerHTML += rowHTML;
    }
  });

  if (aTbody && aTbody.innerHTML === '') {
    aTbody.innerHTML = '<tr><td colspan="3" class="text-center">No administrators found.</td></tr>';
  }
  if (uTbody && uTbody.innerHTML === '') {
    uTbody.innerHTML = '<tr><td colspan="3" class="text-center">No standard users found.</td></tr>';
  }

  // Filter logs by currentLogFilter tab
  let logsFilteredByTab = logs || [];
  if (currentLogFilter === 'success') {
    logsFilteredByTab = logsFilteredByTab.filter(l => 
      l.status.toLowerCase().includes('success') || 
      l.status.toLowerCase().includes('register') || 
      l.status.toLowerCase().includes('verify') || 
      l.status.toLowerCase().includes('update')
    );
  } else if (currentLogFilter === 'failed') {
    logsFilteredByTab = logsFilteredByTab.filter(l => 
      l.status.toLowerCase().includes('failed')
    );
  } else if (currentLogFilter === 'otp') {
    logsFilteredByTab = logsFilteredByTab.filter(l => 
      l.status.toLowerCase().includes('otp') || 
      l.status.toLowerCase().includes('recovery') || 
      l.status.toLowerCase().includes('reset')
    );
  }

  // Populate Logs
  const safeLogs = logsFilteredByTab;
  if (lTbody) {
    lTbody.innerHTML = '';
    if (safeLogs.length === 0) {
      lTbody.innerHTML = '<tr><td colspan="3" class="text-center">No logs available.</td></tr>';
      document.getElementById('log-history-footer').style.display = 'none';
    } else {
      const logsToShow = showAllLogs ? safeLogs : safeLogs.slice(0, 50);

      logsToShow.forEach(l => {
        const badge = l.status.includes('Success') ? 'badge-success' : 'badge-failed';
        const logUser = (users || []).find(u => u.username === l.username);
        const roleClass = logUser && logUser.role === 'admin' ? 'log-link-admin' : 'log-link-user';
        const timeStr = new Date(l.created_at).toLocaleString();

        const displayLogUser = highlightText(l.username, query);
        const displayLogStatus = highlightText(l.status, query);

        lTbody.innerHTML += `
          <tr>
            <td style="font-size:0.85rem; color:var(--text-secondary);">${timeStr}</td>
            <td><a href="javascript:void(0)" onclick="viewUserProfile('${l.username}')" class="${roleClass}">${displayLogUser}</a></td>
            <td><span class="badge ${badge}">${displayLogStatus}</span></td>
          </tr>
        `;
      });

      // Handle footer button visibility and text
      const footer = document.getElementById('log-history-footer');
      const toggleBtn = document.getElementById('btn-toggle-logs');

      if (safeLogs.length > 50) {
        footer.style.display = 'block';
        toggleBtn.textContent = showAllLogs ? 'Show Less (Latest 50)' : `View All History (${safeLogs.length} entries)`;
      } else {
        footer.style.display = 'none';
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
    if (analyticsChartInstance) analyticsChartInstance.destroy();
    return;
  }

  const aggregatedData = {};

  logs.forEach(l => {
    const dateStr = new Date(l.created_at).toLocaleDateString();
    if (!aggregatedData[dateStr]) {
      aggregatedData[dateStr] = { success: 0, failed: 0 };
    }
    if (l.status.includes('Success')) aggregatedData[dateStr].success += 1;
    if (l.status.includes('Failed')) aggregatedData[dateStr].failed += 1;
  });

  // Sort dates chronologically (oldest to newest left to right)
  const sortedDates = Object.keys(aggregatedData).sort((a, b) => new Date(a) - new Date(b)).slice(-7);

  const labels = sortedDates;
  const successData = sortedDates.map(d => aggregatedData[d].success);
  const failedData = sortedDates.map(d => aggregatedData[d].failed);

  if (analyticsChartInstance) {
    analyticsChartInstance.destroy();
  }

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
        legend: { labels: { color: '#f8fafc', font: { family: 'Inter', size: 11 } } }
      },
      scales: {
        x: { ticks: { color: '#94a3b8' }, grid: { display: false } },
        y: {
          beginAtZero: true,
          ticks: { color: '#94a3b8', stepSize: 1 },
          grid: { color: 'rgba(255,255,255,0.05)' }
        }
      }
    }
  });
}

function toggleViewAllLogs() {
  showAllLogs = !showAllLogs;
  loadAdminData();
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
      <div style="margin-bottom: 4px;"><i class="fa-solid fa-envelope" style="width:20px;"></i> ${u.gmail || 'N/A'}</div>
      <div style="margin-bottom: 4px;"><i class="fa-solid fa-phone" style="width:20px;"></i> ${u.contact_number || 'N/A'}</div>
      <div><i class="fa-solid fa-location-dot" style="width:20px;"></i> ${u.address || 'N/A'}</div>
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

    // Password Match Checking logic (Real-time)
    const pInput = document.getElementById('reg-password');
    const cInput = document.getElementById('reg-confirm-password');
    const msg = document.getElementById('reg-match-msg');

    if (pInput && cInput && msg) {
      const checkMatch = () => {
        if (!cInput.value) {
          msg.textContent = '';
          return;
        }
        if (pInput.value === cInput.value) {
          msg.textContent = 'Passwords match';
          msg.className = 'match-text match-success';
        } else {
          msg.textContent = 'Passwords do not match';
          msg.className = 'match-text match-error';
        }
      };
      pInput.addEventListener('input', checkMatch);
      cInput.addEventListener('input', checkMatch);
    }

    // Password Strength Logic
    const passInput = document.getElementById('reg-password');
    const meter = document.getElementById('strength-bar');
    const label = document.getElementById('strength-label');

    if (passInput && meter && label) {
      passInput.addEventListener('input', function () {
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

        updatePasswordChecklist(val, 'register-password-requirements');
      });
    }
  }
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

  if (typeof emailjs === 'undefined') {
    if (btnSubmit) {
      btnSubmit.disabled = false;
      btnSubmit.textContent = 'Register Account';
    }
    return showAlert('Email service is unavailable. Please refresh the page.', 'error');
  }

  emailjs.send("service_mez6msc", "template_09jclhp", {
    user_email: registerPendingUser.email,
    otp: registerOTP
  })
  .then(() => {
    showAlert('Verification code sent to your Gmail!', 'success');
    document.getElementById('register-form').classList.add('d-none');
    document.getElementById('register-verify-form').classList.remove('d-none');
    document.getElementById('verify-email-display').textContent = registerPendingUser.email;
  })
  .catch((err) => {
    console.error('EmailJS Error:', err);
    showAlert('Failed to send verification email. Check your connection.', 'error');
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

    // Password Match Checking logic (Real-time)
    const pInput = document.getElementById('edit-password');
    const cInput = document.getElementById('edit-confirm-password');
    const msg = document.getElementById('edit-match-msg');

    if (pInput && cInput && msg) {
      const checkMatch = () => {
        if (!cInput.value) {
          msg.textContent = '';
          return;
        }
        if (pInput.value === cInput.value) {
          msg.textContent = 'Passwords match';
          msg.className = 'match-text match-success';
        } else {
          msg.textContent = 'Passwords do not match';
          msg.className = 'match-text match-error';
        }
      };
      pInput.addEventListener('input', checkMatch);
      cInput.addEventListener('input', checkMatch);
    }

    // Add Password Strength checking and requirements list toggle
    const meter = document.getElementById('strength-bar');
    const label = document.getElementById('strength-label');
    if (pInput && meter && label) {
      pInput.addEventListener('input', function() {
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

        updatePasswordChecklist(val, 'profile-password-requirements');
      });
    }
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

  // Handle Password Update if provided
  let passwordChanged = false;
  if (newPass) {
    if (newPass !== confirmPass) {
      return showAlert('New passwords do not match.', 'error');
    }
    if (!validatePasswordStrength(newPass)) {
      return showAlert('New password must be at least 8 chars, contain 1 UPPER, 1 lower, and 1 number.', 'error');
    }

    const { error: authError } = await supabaseClient.auth.updateUser({ password: newPass });
    if (authError) {
      return showAlert('Error updating password: ' + authError.message, 'error');
    }
    passwordChanged = true;
  }

  const selectedAvatar = document.getElementById('edit-avatar').value;

  const updateData = {
    first_name: fName,
    last_name: lName,
    contact_number: number,
    address: address,
    gmail: gmail.toLowerCase(),
    tfa_question: tfaQ,
    tfa_answer: tfaA
  };

  if (selectedAvatar) {
    updateData.avatar = selectedAvatar;
  }

  const logMsg = passwordChanged ? 'Changed Password & Updated Profile' : 'Updated Profile';

  // Check if Gmail changed to trigger OTP
  if (newGmailNormalized !== currentProfile.gmail) {
    profileUpdateOTP = Math.floor(1000 + Math.random() * 9000).toString();
    profilePendingUpdate = {
      updateData,
      passwordChanged,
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
    if (typeof emailjs === 'undefined') {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Save All Changes';
      }
      return showAlert('Email service is unavailable. Please refresh the page.', 'error');
    }

    emailjs.send("service_mez6msc", "template_09jclhp", {
      user_email: newGmailNormalized,
      otp: profileUpdateOTP
    })
    .then(() => {
      showAlert('Verification code sent to your NEW Gmail!', 'success');
      document.getElementById('profile-form').classList.add('d-none');
      document.getElementById('profile-verify-form').classList.remove('d-none');
      document.getElementById('verify-new-gmail-display').textContent = newGmailNormalized;
    })
    .catch((err) => {
      console.error('EmailJS Error:', err);
      showAlert('Failed to send verification email. Try again.', 'error');
    })
    .finally(() => {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Save All Changes';
      }
    });
    return; // Stop here, wait for verification
  }

  // NO GMAIL CHANGE - Proceed with normal database update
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

  if (inputCode === profileUpdateOTP) {
    const { updateData, username, role, newEmail, passwordChanged } = profilePendingUpdate;

    // 1. Update Gmail in Hub (profiles table)
    const { error: dbError } = await supabaseClient
      .from('profiles')
      .update(updateData)
      .eq('username', username);

    if (dbError) return showAlert('Error updating database: ' + dbError.message, 'error');

    // 2. Update Email in Auth (Supabase Auth)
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
  document.getElementById('profile-verify-form').classList.add('d-none');
  document.getElementById('profile-form').classList.remove('d-none');
  const alertCont = document.getElementById('alert-container');
  if (alertCont) alertCont.innerHTML = '';
}
