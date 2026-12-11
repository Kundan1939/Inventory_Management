/**
 * IT Asset Manager — Enterprise Frontend Application
 * Multi-View Single-Page Architecture: Dashboard, Inventory, Scan, Register, Reports, Settings
 */

const $ = id => document.getElementById(id);

let html5QrCode = null;
let isScanning = false;
let currentFilter = 'All';
let currentType = 'All';
let currentOs = 'All';
let currentOsVersion = 'All';
let allOsVersionsCache = [];
let searchDebounce = null;
let availableCameras = [];
let selectedCameraId = '__facing_environment__';
let selectedCameraFacing = 'environment';
let isCameraSwitching = false;
let currentActiveView = 'dashboard';

// Current authenticated user & RBAC helpers
const CURRENT_USER = (typeof window !== 'undefined' && window.CURRENT_USER) ? window.CURRENT_USER : {
  id: null,
  username: 'admin',
  full_name: 'Super Admin',
  role: 'super_admin',
  permissions: { is_super_admin: true, is_admin: true, can_modify_assets: true, can_delete: true, can_manage_users: true }
};

function getUserRole() {
  return (CURRENT_USER && CURRENT_USER.role) ? CURRENT_USER.role : 'user';
}

function isSuperAdmin() {
  return getUserRole() === 'super_admin';
}

function isAdminOrAbove() {
  const r = getUserRole();
  return r === 'admin' || r === 'super_admin';
}

function hasMinRole(minRole) {
  if (minRole === 'super_admin') return isSuperAdmin();
  if (minRole === 'admin') return isAdminOrAbove();
  return true;
}

function applyRoleBasedUI() {
  document.querySelectorAll('[data-min-role]').forEach(el => {
    const reqRole = el.getAttribute('data-min-role');
    if (!hasMinRole(reqRole)) {
      el.style.display = 'none';
    }
  });

  if (!isAdminOrAbove()) {
    VIEW_TITLES.dashboard = 'My Dashboard';
    VIEW_TITLES.inventory = 'My Assigned Assets';
    if ($('sidebarInventoryLabel')) $('sidebarInventoryLabel').textContent = 'My Assigned Assets';
    if ($('dashboardPageTitle')) $('dashboardPageTitle').textContent = 'My Dashboard';
    if ($('dashboardPageSubtitle')) $('dashboardPageSubtitle').textContent = 'Overview of IT hardware, warranties, and devices assigned to your account.';
    if ($('inventoryPageTitle')) $('inventoryPageTitle').textContent = 'My Assigned Assets';
    if ($('inventoryPageSubtitle')) $('inventoryPageSubtitle').textContent = 'View hardware specs, purchase bills, and activity timelines for devices assigned to you.';
  }
}

// Human-readable titles for navigation & breadcrumbs
const VIEW_TITLES = {
  dashboard: 'Dashboard',
  inventory: 'Asset Inventory',
  employees: 'Employees',
  repairs: 'Repairs & Service',
  licenses: 'Software Licenses',
  scan: 'Scan Barcode',
  register: 'Register Asset',
  logs: 'Audit Trail & Activity',
  reports: 'Reports',
  settings: 'Settings',
  handovers: 'Handover Requests',
  users: 'Users & Roles'
};

let currentInventoryPage = 1;
let currentInventoryPerPage = 50;
let currentInventorySortBy = 'id';
let currentInventorySortDir = 'desc';
let selectedAssetIds = new Set();

let allEmployeesCache = [];
let allAssetsCache = [];
let empSearchDebounce = null;

function getOsIconSvg(osName) {
  const osLower = (osName || '').toLowerCase();
  if (osLower.includes('win')) {
    return `<svg class="os-svg-icon" width="12" height="12" viewBox="0 0 24 24" fill="currentColor" style="display:inline-block; vertical-align:-1px; margin-right:3px;"><path d="M0 3.449L9.75 2.1v9.451H0m10.949-9.602L24 0v11.4H10.949M0 12.6h9.75v9.451L0 20.699M10.949 12.6H24V24l-12.902-1.799"/></svg>`;
  } else if (osLower.includes('mac') || osLower.includes('apple') || osLower.includes('darwin')) {
    return `<svg class="os-svg-icon" width="12" height="12" viewBox="0 0 24 24" fill="currentColor" style="display:inline-block; vertical-align:-1px; margin-right:3px;"><path d="M18.71 19.5c-.83 1.24-1.71 2.45-3.05 2.47-1.34.03-1.77-.79-3.29-.79-1.53 0-2 .77-3.27.82-1.31.05-2.3-1.32-3.14-2.53C4.25 17 2.94 12.45 4.7 9.39c.87-1.52 2.43-2.48 4.12-2.51 1.28-.02 2.5.87 3.29.87.78 0 2.26-1.07 3.81-.91.65.03 2.47.26 3.64 1.98-.09.06-2.17 1.28-2.15 3.81.03 3.02 2.65 4.03 2.68 4.04-.03.07-.42 1.44-1.38 2.83M15.97 6.37c.61-.75 1.04-1.8 0.92-2.87-.9.04-2 .6-2.64 1.35-.57.65-1.06 1.73-.93 2.76 1.01.08 2.03-.5 2.65-1.24z"/></svg>`;
  } else {
    return `<svg class="os-svg-icon" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="display:inline-block; vertical-align:-1px; margin-right:3px;"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`;
  }
}


// Safe format codes for Html5Qrcode
// [0=AZTEC, 1=CODABAR, 2=CODE_39, 3=CODE_93, 4=CODE_128, 5=DATA_MATRIX, 6=EAN_8, 7=EAN_13, 8=ITF, 10=PDF_417, 11=QR_CODE, 12=UPC_A, 13=UPC_E]
const ALL_BARCODE_FORMATS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13];
const QR_BARCODE_FORMATS = [0, 5, 11];
const LINEAR_BARCODE_FORMATS = [1, 2, 3, 4, 6, 7, 8, 10, 12, 13];

let currentScanMode = 'auto'; // 'auto' | 'qr' | 'barcode' | 'ocr'
let ocrMediaStream = null;
let isHandlingScanResult = false;
let liveAssistTimer = null;
let nativeDetectTimer = null;
let nativeBarcodeDetector = null;
let isLiveAssistBusy = false;
let _liveFrameTick = 0;
let _scanCaptureCanvas = null;

// Ensure global Html5QrcodeSupportedFormats exists to prevent ReferenceError
if (typeof window !== 'undefined') {
  if (window.__Html5QrcodeLibrary__ && window.__Html5QrcodeLibrary__.Html5QrcodeSupportedFormats) {
    window.Html5QrcodeSupportedFormats = window.__Html5QrcodeLibrary__.Html5QrcodeSupportedFormats;
  }
}

// Crisp Sound Effects via Web Audio API (100% offline)
function playBeep(type = 'success') {
  try {
    const ctx = new (window.AudioContext || window.webkitAudioContext)();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.connect(gain);
    gain.connect(ctx.destination);

    if (type === 'success') {
      osc.type = 'sine';
      osc.frequency.setValueAtTime(1046.5, ctx.currentTime);
      osc.frequency.setValueAtTime(1318.5, ctx.currentTime + 0.08);
      gain.gain.setValueAtTime(0.18, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.22);
      osc.start();
      osc.stop(ctx.currentTime + 0.24);
    } else {
      osc.type = 'sawtooth';
      osc.frequency.setValueAtTime(220, ctx.currentTime);
      gain.gain.setValueAtTime(0.18, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.3);
      osc.start();
      osc.stop(ctx.currentTime + 0.3);
    }
  } catch (e) {}
}

// Enterprise Toast Notifications
function toast(message, type = 'info') {
  const el = $('toast');
  if (!el) return;
  el.textContent = message;
  el.className = `show ${type}`;
  clearTimeout(el._timer);
  el._timer = setTimeout(() => {
    el.className = '';
  }, 4500);
}

function getCsrfToken() {
  if (typeof window !== 'undefined' && window.CSRF_TOKEN) return window.CSRF_TOKEN;
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? (meta.getAttribute('content') || '') : '';
}

// Direct, seamless API Helper (with automatic CSRF protection)
async function api(path, options = {}) {
  const csrf = getCsrfToken();
  const headers = {
    'X-Web-UI': '1',
    ...(csrf ? { 'X-CSRF-Token': csrf } : {}),
    ...(options.body ? { 'Content-Type': 'application/json' } : {})
  };

  const res = await fetch(path, { ...options, headers });
  let data = null;
  const contentType = res.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    data = await res.json();
  }

  if (res.status === 401) {
    const serverMessage = (data && data.error) ? data.error : '';
    const sessionExpired = !serverMessage || /unauthorized:\s*(login|required|valid asset_api_key)/i.test(serverMessage);
    const errorMsg = sessionExpired
      ? 'Session error or expired. Please sign in again.'
      : serverMessage;
    toast(errorMsg, 'error');
    throw new Error(errorMsg);
  }

  if (!res.ok) {
    const errorMsg = (data && data.error) ? data.error : `HTTP ${res.status}`;
    toast(errorMsg, 'error');
    throw new Error(errorMsg);
  }

  return data;
}

// =============================================================================
// NAVIGATION & VIEW SWITCHING
// =============================================================================

const STANDARD_ASSET_CATEGORIES = [
  'Laptop', 'Desktop', 'Phone', 'Headphone', 'Keyboard', 'Mouse',
  'Server', 'Network', 'Monitor', 'Printer', 'Audio / Conference', 'Tablet', 'Other'
];

let lastStatsTotal = 0;
let lastStatsByType = {};

function renderSidebarCategories(totalAssets = lastStatsTotal, byType = lastStatsByType) {
  lastStatsTotal = totalAssets || 0;
  lastStatsByType = byType || {};
  const container = $('sidebarCategorySubmenu');
  if (!container) return;

  const extraTypes = Object.keys(lastStatsByType).filter(
    t => t && t !== 'Uncategorized' && !STANDARD_ASSET_CATEGORIES.includes(t)
  );
  const categories = [...STANDARD_ASSET_CATEGORIES, ...extraTypes];

  let html = `
    <a class="nav-sublink ${currentType === 'All' ? 'active' : ''}" data-category="All" onclick="selectSidebarCategory('All')">
      <span>All Assets</span>
      <span class="nav-subbadge">${lastStatsTotal}</span>
    </a>
  `;

  for (const cat of categories) {
    const count = lastStatsByType[cat] || 0;
    html += `
      <a class="nav-sublink ${currentType === cat ? 'active' : ''}" data-category="${escapeHtml(cat)}" onclick="selectSidebarCategory(this.dataset.category)">
        <span>${escapeHtml(cat)}</span>
        <span class="nav-subbadge">${count}</span>
      </a>
    `;
  }
  container.innerHTML = html;
}

function updateSidebarCategoryActiveState() {
  document.querySelectorAll('#sidebarCategorySubmenu .nav-sublink').forEach(el => {
    el.classList.toggle('active', el.dataset.category === currentType);
  });
}

function onSidebarInventoryClick() {
  const grp = $('navInventoryGroup');
  if (currentActiveView === 'inventory' && currentType === 'All') {
    if (grp) grp.classList.toggle('open');
    return;
  }
  if (grp) grp.classList.add('open');
  selectSidebarCategory('All');
}

function selectSidebarCategory(category) {
  currentType = category || 'All';
  currentInventoryPage = 1;
  if ($('typeFilterSelect')) {
    $('typeFilterSelect').value = currentType;
  }
  const grp = $('navInventoryGroup');
  if (grp) grp.classList.add('open');
  updateSidebarCategoryActiveState();
  if (currentActiveView !== 'inventory') {
    switchView('inventory');
  } else {
    loadAssets();
  }
}

function switchView(viewName) {
  if (!VIEW_TITLES[viewName]) viewName = 'dashboard';
  if ((viewName === 'users' || viewName === 'handovers') && !isSuperAdmin()) {
    viewName = 'dashboard';
  }
  if (['employees', 'scan', 'register', 'logs', 'reports', 'settings'].includes(viewName) && !isAdminOrAbove()) {
    viewName = 'dashboard';
  }
  currentActiveView = viewName;
  window.location.hash = viewName;

  // Update navigation items in sidebar
  document.querySelectorAll('.nav-link').forEach(link => {
    link.classList.toggle('active', link.dataset.view === viewName);
  });
  if (viewName === 'inventory') {
    const grp = $('navInventoryGroup');
    if (grp) grp.classList.add('open');
  }

  // Toggle view containers
  document.querySelectorAll('.app-view').forEach(view => {
    view.classList.toggle('active', view.id === `view-${viewName}`);
  });

  // Update topbar breadcrumb text
  const breadcrumb = $('activeBreadcrumb');
  if (breadcrumb) {
    breadcrumb.textContent = VIEW_TITLES[viewName];
  }

  // Close mobile sidebar if open
  const sidebar = $('appSidebar');
  if (sidebar && sidebar.classList.contains('open')) {
    sidebar.classList.remove('open');
  }

  // Unconditionally release camera stream when navigating away from scan view
  if (viewName !== 'scan' && isScanning) {
    stopCamera();
  }

  // View-specific data loading
  if (viewName === 'inventory') {
    loadAssets();
    loadConfigAlerts();
    if (typeof syncInventoryStickyScrollbar === 'function') {
      requestAnimationFrame(syncInventoryStickyScrollbar);
    }
  } else if (viewName === 'employees') {
    loadEmployees();
  } else if (viewName === 'dashboard') {
    loadStats();
    loadRecentAssets();
    loadConfigAlerts();
  } else if (viewName === 'scan') {
    populateCameras(true);
    updateCameraFacingUI();
  } else if (viewName === 'logs') {
    loadAuditLogs();
  } else if (viewName === 'repairs') {
    if (typeof loadRepairsView === 'function') loadRepairsView();
  } else if (viewName === 'licenses') {
    if (typeof loadLicensesView === 'function') loadLicensesView();
  } else if (viewName === 'reports') {
    renderReportsView();
  } else if (viewName === 'settings') {
    refreshDynamicNetworkIp();
    fetchAgentEnrollmentToken();
    if (typeof loadBackupsAndNotifSettings === 'function') loadBackupsAndNotifSettings();
  } else if (viewName === 'users') {
    loadUsers();
  } else if (viewName === 'handovers') {
    if (typeof loadHandoverRequests === 'function') loadHandoverRequests();
  }

  window.scrollTo({ top: 0, behavior: 'smooth' });
}

function toggleMobileSidebar() {
  const sidebar = $('appSidebar');
  if (sidebar) {
    sidebar.classList.toggle('open');
  }
}

// =============================================================================
// CAMERA & SCANNER ENGINE
// =============================================================================

function detectCameraFacingFromLabel(label) {
  const s = (label || '').toLowerCase();
  if (/(back|rear|environment|world|traseira|trasera)/i.test(s)) return 'environment';
  if (/(front|user|selfie|facetime|integrated|internal|webcam|frontal)/i.test(s)) return 'user';
  return null;
}

function updateCameraFacingUI() {
  const isFront = selectedCameraFacing === 'user';
  const btnBack = $('btnCamFacingBack');
  const btnFront = $('btnCamFacingFront');
  if (btnBack) btnBack.classList.toggle('active', !isFront);
  if (btnFront) btnFront.classList.toggle('active', isFront);

  const select = $('cameraSelect');
  if (select) {
    const targetVal = selectedCameraId || (isFront ? '__facing_user__' : '__facing_environment__');
    const hasOpt = Array.from(select.options).some(o => o.value === targetVal);
    select.value = hasOpt ? targetVal : (isFront ? '__facing_user__' : '__facing_environment__');
  }

  const headerLbl = $('btnFlipCameraHeaderLabel');
  if (headerLbl) headerLbl.textContent = isFront ? 'Switch to Back' : 'Switch to Front';

  const overlayLbl = $('btnFlipCameraOverlayLabel');
  if (overlayLbl) overlayLbl.textContent = isFront ? 'Back' : 'Front';

  const badge = $('scannerCamBadge');
  if (badge) {
    if (selectedCameraId && !selectedCameraId.startsWith('__facing_')) {
      const cam = availableCameras.find(c => c.id === selectedCameraId);
      const lbl = (cam && cam.label) ? cam.label.slice(0, 26) : (isFront ? 'Front Camera' : 'Back Camera');
      badge.textContent = lbl;
    } else {
      badge.textContent = isFront ? 'Front Camera' : 'Back Camera';
    }
  }
}

// Populate Camera Selector (preserves explicit Front/Back facing choices)
async function populateCameras(preserveSelection = true) {
  const select = $('cameraSelect');
  if (!select) return;

  const prevVal = preserveSelection ? (selectedCameraId || (selectedCameraFacing === 'user' ? '__facing_user__' : '__facing_environment__')) : '__facing_environment__';

  const buildDefaultOptions = () => {
    select.innerHTML = '';
    const optBack = document.createElement('option');
    optBack.value = '__facing_environment__';
    optBack.textContent = 'Back / Rear Camera (Auto)';
    select.appendChild(optBack);

    const optFront = document.createElement('option');
    optFront.value = '__facing_user__';
    optFront.textContent = 'Front / Selfie Camera (Auto)';
    select.appendChild(optFront);
  };

  buildDefaultOptions();

  try {
    let devices = [];
    if (navigator.mediaDevices && navigator.mediaDevices.enumerateDevices) {
      const allDevs = await navigator.mediaDevices.enumerateDevices();
      devices = (allDevs || [])
        .filter(d => d.kind === 'videoinput')
        .map((d, i) => ({ id: d.deviceId, label: d.label || `Camera ${i + 1}` }));
    } else {
      const Html5QrcodeClass = window.Html5Qrcode || (window.__Html5QrcodeLibrary__ && window.__Html5QrcodeLibrary__.Html5Qrcode);
      if (Html5QrcodeClass && Html5QrcodeClass.getCameras) {
        devices = (await Html5QrcodeClass.getCameras()) || [];
      }
    }
    availableCameras = devices.filter(d => d && d.id);

    availableCameras.forEach((cam, i) => {
      const opt = document.createElement('option');
      opt.value = cam.id;
      const facingHint = detectCameraFacingFromLabel(cam.label);
      const tag = facingHint === 'environment' ? ' [Back]' : (facingHint === 'user' ? ' [Front]' : '');
      const baseLabel = cam.label || `Camera ${i + 1}`;
      opt.textContent = (tag && !baseLabel.toLowerCase().includes(tag.trim().toLowerCase().slice(1, -1)))
        ? `${baseLabel}${tag}`
        : baseLabel;
      select.appendChild(opt);
    });

    const stillExists = prevVal.startsWith('__facing_') || availableCameras.some(c => c.id === prevVal);
    selectedCameraId = stillExists ? prevVal : '__facing_environment__';
  } catch (err) {
    selectedCameraId = prevVal.startsWith('__facing_') ? prevVal : '__facing_environment__';
  }
  updateCameraFacingUI();
}

async function restartActiveCameraSafely() {
  if (isCameraSwitching) return;
  isCameraSwitching = true;
  try {
    await stopCamera();
    // Brief pause so mobile camera hardware releases lock before re-acquiring opposite lens
    await new Promise(resolve => setTimeout(resolve, 150));
    await startCamera();
  } finally {
    isCameraSwitching = false;
  }
}

async function setCameraFacing(facing) {
  const norm = (facing === 'user') ? 'user' : 'environment';
  selectedCameraFacing = norm;
  selectedCameraId = (norm === 'user') ? '__facing_user__' : '__facing_environment__';
  updateCameraFacingUI();

  if (isScanning) {
    await restartActiveCameraSafely();
  } else {
    toast(`Camera set to ${norm === 'user' ? 'Front Camera' : 'Back Camera'}`, 'info');
  }
}

async function flipCameraFacing() {
  const nextFacing = (selectedCameraFacing === 'user') ? 'environment' : 'user';
  if (selectedCameraId && !selectedCameraId.startsWith('__facing_') && availableCameras.length >= 2) {
    const matchOpposite = availableCameras.find(c => c.id !== selectedCameraId && detectCameraFacingFromLabel(c.label) === nextFacing);
    const curIdx = availableCameras.findIndex(c => c.id === selectedCameraId);
    const nextCam = matchOpposite || availableCameras[(curIdx + 1) % availableCameras.length];
    if (nextCam) {
      await switchCamera(nextCam.id);
      return;
    }
  }
  await setCameraFacing(nextFacing);
}

async function switchCamera(cameraId) {
  if (cameraId === '__facing_user__') {
    await setCameraFacing('user');
    return;
  }
  if (cameraId === '__facing_environment__' || !cameraId) {
    await setCameraFacing('environment');
    return;
  }
  selectedCameraId = cameraId;
  const cam = availableCameras.find(c => c.id === cameraId);
  const detected = cam ? detectCameraFacingFromLabel(cam.label) : null;
  if (detected) selectedCameraFacing = detected;
  updateCameraFacingUI();
  if (isScanning) {
    await restartActiveCameraSafely();
  }
}

function setScanMode(mode) {
  const valid = ['auto', 'qr', 'barcode', 'ocr'];
  currentScanMode = valid.includes(mode) ? mode : 'auto';

  document.querySelectorAll('[data-scan-mode]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.scanMode === currentScanMode);
  });

  const laser = $('scannerLaserBox');
  if (laser) {
    laser.classList.remove('mode-qr', 'mode-barcode', 'mode-ocr');
    if (currentScanMode !== 'auto') {
      laser.classList.add(`mode-${currentScanMode}`);
    }
  }

  const hintEl = $('scanModeHint');
  const capBtn = $('btnCaptureFrame');
  const capLabel = $('btnCaptureFrameLabel');
  if (currentScanMode === 'qr') {
    if (hintEl) hintEl.innerHTML = '<strong>QR Code Mode:</strong> Optimizes camera &amp; decoder strictly for QR / DataMatrix labels (extracts serial from plain text, URLs, or JSON).';
    if (capLabel) capLabel.textContent = 'Capture Snapshot & Decode QR Code';
    if (capBtn) capBtn.className = 'btn btn-secondary btn-sm';
  } else if (currentScanMode === 'barcode') {
    if (hintEl) hintEl.innerHTML = '<strong>Barcode (1D) Mode:</strong> Align horizontal barcode inside the green laser guide for fast 1D serial capture.';
    if (capLabel) capLabel.textContent = 'Capture Snapshot & Decode Barcode';
    if (capBtn) capBtn.className = 'btn btn-secondary btn-sm';
  } else if (currentScanMode === 'ocr') {
    if (hintEl) hintEl.innerHTML = '<strong>Text OCR Mode:</strong> Reads printed serial numbers and hardware labels (S/N, Service Tag, Model) without barcode triggers. Aim at label and click Capture.';
    if (capLabel) capLabel.textContent = 'Capture Frame & Read Printed Text (OCR)';
    if (capBtn) capBtn.className = 'btn btn-primary btn-sm';
  } else {
    if (hintEl) hintEl.innerHTML = '<strong>Auto Mode:</strong> Live camera reads both QR codes &amp; 1D barcodes, or click Capture below to run QR + Barcode + Text OCR together.';
    if (capLabel) capLabel.textContent = 'Snapshot & AI Scan (QR / Barcode / Text OCR)';
    if (capBtn) capBtn.className = 'btn btn-secondary btn-sm';
  }

  if (isScanning) {
    stopCamera().then(() => startCamera());
  }
}

function parseScannedSerialPayload(rawText) {
  const raw = (rawText || '').trim();
  if (!raw) return '';

  // 1. JSON QR payload
  if (raw.startsWith('{') && raw.endsWith('}')) {
    try {
      const obj = JSON.parse(raw);
      for (const k of ['serial_number', 'serialNumber', 'serial', 'sn', 'service_tag', 'serviceTag', 'tag', 'st']) {
        if (obj[k] && String(obj[k]).trim()) {
          return String(obj[k]).trim().toUpperCase();
        }
      }
    } catch (e) {}
  }

  // 2. URL QR payload (e.g. ?sn=... or /servicetag/...)
  if (/^https?:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      for (const k of ['sn', 'serial', 'serialno', 'serial_number', 'servicetag', 'service_tag', 'st', 'tag']) {
        for (const [pk, pv] of u.searchParams.entries()) {
          if (pk.toLowerCase() === k && /^[A-Za-z0-9_-]{4,40}$/.test(pv.trim())) {
            return pv.trim().toUpperCase();
          }
        }
      }
      const mPath = u.pathname.match(/\/(?:servicetag|service-tag|serial|sn|tag)\/([A-Za-z0-9_-]{5,35})(?:\/|$)/i);
      if (mPath) return mPath[1].toUpperCase();
    } catch (e) {}
  }

  // 3. GS1 (21)<serial>
  const mGs1 = raw.match(/\(21\)([A-Za-z0-9_-]{4,35})/);
  if (mGs1) return mGs1[1].toUpperCase();

  // 4. Labeled text inside QR or OCR (e.g. "S/N: ABC123", "Service Tag: 3BZL6Q3", "SN=XYZ")
  const mLbl = raw.match(/\b(?:serial(?:\s*\.?\s*no\.?|\s*number)?|service\s*tag|s\s*\/\s*n|s\s*\/\s*t|sn)\s*[:#=\-\s]\s*([A-Za-z0-9_-]{5,35})\b/i);
  if (mLbl && !/^(number|no|code|tag)$/i.test(mLbl[1])) {
    return mLbl[1].toUpperCase();
  }

  return raw;
}

// Toggle Camera Scanner
async function toggleCamera() {
  if (isScanning) {
    await stopCamera();
  } else {
    await startCamera();
  }
}

function getCameraCandidatesForStream() {
  if (selectedCameraId && !selectedCameraId.startsWith('__facing_')) {
    return [
      { deviceId: { exact: selectedCameraId }, width: { ideal: 1920 }, height: { ideal: 1080 }, frameRate: { ideal: 30 } },
      { deviceId: { exact: selectedCameraId }, width: { ideal: 1280 }, height: { ideal: 720 } },
      { deviceId: { exact: selectedCameraId } },
    ];
  }
  const facing = selectedCameraFacing === 'user' ? 'user' : 'environment';
  const candidates = [
    { facingMode: { exact: facing }, width: { ideal: 1920 }, height: { ideal: 1080 }, frameRate: { ideal: 30 } },
    { facingMode: facing, width: { ideal: 1920 }, height: { ideal: 1080 }, frameRate: { ideal: 30 } },
    { facingMode: facing, width: { ideal: 1280 }, height: { ideal: 720 } },
    { facingMode: facing },
  ];
  const matched = availableCameras.find(c => detectCameraFacingFromLabel(c.label) === facing);
  if (matched) {
    candidates.push({ deviceId: { exact: matched.id }, width: { ideal: 1280 }, height: { ideal: 720 } });
  }
  return candidates;
}

function _captureVideoJpegBlob(video, maxDim = 1280, quality = 0.88, cropRatio = 1.0) {
  return new Promise((resolve, reject) => {
    const vw = video.videoWidth || 1280;
    const vh = video.videoHeight || 720;
    if (!vw || !vh) {
      reject(new Error('Camera frame not ready yet'));
      return;
    }
    const r = (cropRatio > 0 && cropRatio < 1.0) ? cropRatio : 1.0;
    const sw = Math.max(1, Math.round(vw * r));
    const sh = Math.max(1, Math.round(vh * r));
    const sx = Math.floor((vw - sw) / 2);
    const sy = Math.floor((vh - sh) / 2);

    const scale = Math.min(1, maxDim / Math.max(sw, sh));
    const cw = Math.max(1, Math.round(sw * scale));
    const ch = Math.max(1, Math.round(sh * scale));
    if (!_scanCaptureCanvas) _scanCaptureCanvas = document.createElement('canvas');
    _scanCaptureCanvas.width = cw;
    _scanCaptureCanvas.height = ch;
    const ctx = _scanCaptureCanvas.getContext('2d', { willReadFrequently: false });
    ctx.drawImage(video, sx, sy, sw, sh, 0, 0, cw, ch);
    _scanCaptureCanvas.toBlob(blob => {
      if (blob) resolve(blob);
      else reject(new Error('Canvas frame encode failed'));
    }, 'image/jpeg', quality);
  });
}

function applyContinuousCameraFocus() {
  try {
    const vid = document.querySelector('#reader video');
    const stream = vid && vid.srcObject;
    if (!stream || !stream.getVideoTracks) return;
    const track = stream.getVideoTracks()[0];
    if (!track || !track.getCapabilities || !track.applyConstraints) return;
    const caps = track.getCapabilities();
    if (Array.isArray(caps.focusMode) && caps.focusMode.includes('continuous')) {
      track.applyConstraints({ advanced: [{ focusMode: 'continuous' }] }).catch(() => {});
    }
  } catch (e) {}
}

function stopLiveFrameAssist() {
  if (nativeDetectTimer) {
    clearInterval(nativeDetectTimer);
    nativeDetectTimer = null;
  }
  if (liveAssistTimer) {
    clearInterval(liveAssistTimer);
    liveAssistTimer = null;
  }
  isLiveAssistBusy = false;
}

async function startLiveBarcodeEngines() {
  stopLiveFrameAssist();
  if (currentScanMode === 'ocr') return;
  _liveFrameTick = 0;

  // Engine A: Zero-overhead hardware-accelerated native BarcodeDetector (if browser supports it)
  if ('BarcodeDetector' in window) {
    try {
      const wanted = currentScanMode === 'qr'
        ? ['qr_code', 'data_matrix', 'aztec']
        : (currentScanMode === 'barcode'
          ? ['code_128', 'code_39', 'ean_13', 'ean_8', 'upc_a', 'upc_e', 'itf', 'codabar', 'pdf417']
          : ['qr_code', 'data_matrix', 'aztec', 'code_128', 'code_39', 'ean_13', 'ean_8', 'upc_a', 'upc_e', 'itf', 'codabar', 'pdf417']);
      const supported = (typeof window.BarcodeDetector.getSupportedFormats === 'function')
        ? await window.BarcodeDetector.getSupportedFormats()
        : wanted;
      const useFormats = wanted.filter(f => supported.includes(f));
      if (useFormats.length > 0) {
        nativeBarcodeDetector = new window.BarcodeDetector({ formats: useFormats });
        let nativeBusy = false;
        nativeDetectTimer = setInterval(async () => {
          if (!isScanning || isHandlingScanResult || nativeBusy || isCameraSwitching || document.hidden) return;
          const video = document.querySelector('#reader video');
          if (!video || video.readyState < 2 || !video.videoWidth) return;
          nativeBusy = true;
          try {
            const hits = await nativeBarcodeDetector.detect(video);
            if (hits && hits.length && !isHandlingScanResult) {
              const first = hits.find(h => h && h.rawValue && h.rawValue.trim());
              if (first) {
                onBarcodeDetected(first.rawValue, { result: { format: { formatName: String(first.format || 'QR_CODE').toUpperCase() } } });
              }
            }
          } catch (e) {
          } finally {
            nativeBusy = false;
          }
        }, 100);
      }
    } catch (e) {}
  }

  // Engine B: Ultra-fast multi-pass C++ zxingcpp pipeline (~15ms decode, alternating crisp aim-crop & full frame)
  liveAssistTimer = setInterval(async () => {
    if (!isScanning || isHandlingScanResult || isLiveAssistBusy || isCameraSwitching || document.hidden) return;
    const video = document.querySelector('#reader video');
    if (!video || video.readyState < 2 || !video.videoWidth) return;
    isLiveAssistBusy = true;
    try {
      const tick = _liveFrameTick++;
      const useFullFrame = (tick % 3 === 2);
      const blob = useFullFrame
        ? await _captureVideoJpegBlob(video, 1280, 0.86, 1.0)
        : await _captureVideoJpegBlob(video, 1280, 0.90, 0.68);
      if (!isScanning || isHandlingScanResult) return;
      const fd = new FormData();
      fd.append('file', blob, 'frame.jpg');
      fd.append('scan_mode', currentScanMode);
      const resp = await fetch('/api/scan/frame', {
        method: 'POST',
        headers: { 'X-Web-UI': '1', 'X-CSRF-Token': getCsrfToken() },
        body: fd
      });
      if (!resp.ok || !isScanning || isHandlingScanResult) return;
      const res = await resp.json().catch(() => null);
      if (res && res.found && res.raw_payload && !isHandlingScanResult) {
        onBarcodeDetected(
          res.raw_payload,
          { result: { format: { formatName: res.barcode_format || 'QR_CODE' } } },
          res.matched_asset || null
        );
      }
    } catch (e) {
    } finally {
      isLiveAssistBusy = false;
    }
  }, 220);
}

async function startCamera() {
  isHandlingScanResult = false;
  const viewport = $('scanner-viewport');
  if (viewport) viewport.classList.add('active');
  updateCameraFacingUI();

  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    stopCamera();
    toast('Camera access requires HTTPS or localhost. You can still upload a photo below!', 'error');
    return;
  }

  try {
    const readerEl = $('reader');
    if (readerEl) readerEl.innerHTML = '';
    const candidates = getCameraCandidatesForStream();
    let lastErr = null;
    for (const videoConstraints of candidates) {
      try {
        ocrMediaStream = await navigator.mediaDevices.getUserMedia({ video: videoConstraints, audio: false });
        if (ocrMediaStream) break;
      } catch (e) {
        lastErr = e;
      }
    }
    if (!ocrMediaStream) throw (lastErr || new Error('Unable to access selected camera'));

    const vid = document.createElement('video');
    vid.setAttribute('playsinline', '');
    vid.muted = true;
    vid.autoplay = true;
    vid.srcObject = ocrMediaStream;
    if (readerEl) readerEl.appendChild(vid);
    await vid.play().catch(() => {});

    isScanning = true;
    applyContinuousCameraFocus();
    $('btnToggleCamera').textContent = 'Stop Camera';
    $('btnToggleCamera').className = 'btn btn-danger btn-sm';
    if ($('btnCaptureFrame')) $('btnCaptureFrame').style.display = 'block';
    updateCameraFacingUI();
    populateCameras(true);

    const facingTitle = selectedCameraFacing === 'user' ? 'Front Camera' : 'Back Camera';
    if (currentScanMode === 'ocr') {
      toast(`Text OCR (${facingTitle}) ready — Aim at serial label & click Capture`, 'info');
    } else {
      startLiveBarcodeEngines();
      const modeTitle = currentScanMode === 'qr' ? 'QR Code' : (currentScanMode === 'barcode' ? '1D Barcode' : 'QR / Barcode / OCR');
      toast(`${facingTitle} active (${modeTitle}) — High-Accuracy Scan Running`, 'info');
    }
  } catch (err) {
    stopCamera();
    toast('Camera error: ' + (err.message || err) + ' (Ensure camera permission is allowed)', 'error');
  }
}

async function stopCamera() {
  stopLiveFrameAssist();
  if (ocrMediaStream) {
    try {
      ocrMediaStream.getTracks().forEach(t => t.stop());
    } catch (e) {}
    ocrMediaStream = null;
    if ($('reader')) $('reader').innerHTML = '';
  }
  if (html5QrCode && isScanning) {
    try {
      await html5QrCode.stop();
      html5QrCode.clear();
    } catch (e) {}
  }
  html5QrCode = null;
  isScanning = false;
  const viewport = $('scanner-viewport');
  if (viewport) viewport.classList.remove('active');
  $('btnToggleCamera').textContent = 'Start Camera Scan';
  $('btnToggleCamera').className = 'btn btn-primary btn-sm';
  if ($('btnCaptureFrame')) $('btnCaptureFrame').style.display = 'none';
}

// Capture current video frame from active camera and run fast binary JPEG scan
async function captureCameraSnapshot() {
  const video = document.querySelector('#reader video');
  if (!video) {
    toast('Camera is not active. Click "Start Camera Scan" first.', 'warning');
    return;
  }
  const label = currentScanMode === 'ocr'
    ? 'Capturing frame & reading printed text (OCR)...'
    : `Capturing frame (${currentScanMode.toUpperCase()} mode)...`;
  toast(label, 'info');
  try {
    const blob = await _captureVideoJpegBlob(video, 1280, 0.86);
    const snapFile = new File([blob], 'camera_snapshot.jpg', { type: 'image/jpeg' });
    await processImageScan(snapFile, null);
  } catch (err) {
    console.error('Snapshot error:', err);
    toast('Error capturing camera frame: ' + err.message, 'error');
  }
}

// When QR Code or Barcode is Detected via Live Camera
async function onBarcodeDetected(decodedText, decodedResult, preMatchedAsset = null) {
  if (!decodedText || isHandlingScanResult) return;
  isHandlingScanResult = true;
  try {
    playBeep('success');
    stopCamera().catch(() => {});

    const rawText = decodedText.trim();
    const cleanSerial = parseScannedSerialPayload(rawText) || rawText;
    const fmtName = decodedResult && decodedResult.result && decodedResult.result.format
      ? (decodedResult.result.format.formatName || String(decodedResult.result.format))
      : (currentScanMode === 'qr' ? 'QR_CODE' : 'BARCODE');
    const isQr = /qr|matrix|aztec/i.test(fmtName);

    toast(`${isQr ? 'QR Scanned' : 'Barcode Scanned'}: ${cleanSerial}`, 'success');

    // Set Serial Number & Barcode
    if ($('serial_number')) $('serial_number').value = cleanSerial;
    if ($('barcode')) $('barcode').value = cleanSerial;
    if ($('quickBarcodeInput')) $('quickBarcodeInput').value = cleanSerial;
    if (rawText !== cleanSerial && $('aiTextInput')) {
      $('aiTextInput').value = rawText;
    }

    renderRawScanCandidates({
      detected_method: isQr ? 'QR Code' : 'Barcode',
      barcodes_found: [rawText],
      ocr_lines_found: rawText !== cleanSerial ? [cleanSerial] : []
    });

    if (preMatchedAsset) {
      fillForm(preMatchedAsset);
      $('assetId').value = preMatchedAsset.id;
      if ($('formHeaderTitle')) $('formHeaderTitle').textContent = `Edit Asset #${preMatchedAsset.id}`;
      $('autoSource').style.display = 'flex';
      $('autoSourceText').textContent = `Existing asset record loaded (#${preMatchedAsset.id}) — Mode: Update`;
      updateInspector(preMatchedAsset);
      toast(`Existing asset #${preMatchedAsset.id} loaded!`, 'success');
      return;
    }

    // Auto-fetch and fill specs
    const autoFillEnabled = $('autoFillOnScanToggle') ? $('autoFillOnScanToggle').checked : true;
    if (autoFillEnabled) {
      await fetchAndFillDeviceDetails(cleanSerial, rawText !== cleanSerial ? rawText : '');
    }
  } finally {
    isHandlingScanResult = false;
  }
}

// Scan QR / Barcode / OCR Label from Uploaded Photo/Image
async function scanBarcodeFromFile(event) {
  const file = event.target.files && event.target.files[0];
  if (!file) return;
  await processImageScan(file, null);
  event.target.value = '';
}

// Universal Image Processor (handles both File upload and Camera Snapshot)
async function processImageScan(file, base64Url) {
  const modeMsg = currentScanMode === 'ocr'
    ? 'Reading printed sticker text with RapidOCR...'
    : (currentScanMode === 'qr' ? 'Decoding QR code from image...' : 'Analyzing image (QR / Barcode / OCR)...');
  toast(modeMsg, 'info');
  try {
    let resp;
    if (file) {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('scan_mode', currentScanMode);
      resp = await fetch('/api/scan/image', {
        method: 'POST',
        headers: { 'X-Web-UI': '1', 'X-CSRF-Token': getCsrfToken() },
        body: formData
      });
    } else if (base64Url) {
      resp = await fetch('/api/scan/image', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Web-UI': '1',
          'X-CSRF-Token': getCsrfToken()
        },
        body: JSON.stringify({ image_base64: base64Url, scan_mode: currentScanMode })
      });
    }

    if (!resp || !resp.ok) {
      const errData = await resp.json().catch(() => ({}));
      throw new Error(errData.error || ('Server error ' + resp.status));
    }

    const res = await resp.json();
    if (!res.ok || !res.device) {
      throw new Error('No barcode, QR code, or readable text detected');
    }

    const dev = res.device;
    const sn = dev.serial_number || dev.barcode;
    const hasRawText = (res.ocr_lines_found && res.ocr_lines_found.length > 0) || (res.barcodes_found && res.barcodes_found.length > 0);

    if (!sn && !dev.manufacturer && !dev.model && !hasRawText) {
      const noHitMsg = currentScanMode === 'qr'
        ? 'No QR code found. Try "Auto" or "Text OCR" mode if scanning printed text.'
        : (currentScanMode === 'barcode'
          ? 'No 1D barcode found. Try "QR Code" or "Text OCR" mode.'
          : 'Could not read serial number or text on label. Hold closer or improve lighting.');
      toast(noHitMsg, 'warning');
      return;
    }

    playBeep('success');
    if (isScanning) {
      await stopCamera();
    }

    // Populate Form Fields
    if (sn) {
      if ($('serial_number')) $('serial_number').value = sn;
      if ($('barcode')) $('barcode').value = dev.barcode || sn;
      if ($('quickBarcodeInput')) $('quickBarcodeInput').value = sn;
    }
    if (dev.manufacturer && $('manufacturer')) $('manufacturer').value = dev.manufacturer;
    if (dev.model && $('model')) $('model').value = dev.model;
    if (dev.product_code && $('product_code')) $('product_code').value = dev.product_code;
    if (dev.asset_type && $('asset_type')) $('asset_type').value = dev.asset_type;
    if (dev.cpu && $('cpu')) $('cpu').value = dev.cpu;
    if (dev.ram && $('ram')) $('ram').value = dev.ram;
    if (dev.storage && $('storage')) $('storage').value = dev.storage;
    if (dev.os_name && $('os_name')) $('os_name').value = dev.os_name;
    if (dev.notes && $('notes')) $('notes').value = dev.notes;
    if (res.ocr_lines_found && res.ocr_lines_found.length > 0 && $('aiTextInput')) {
      $('aiTextInput').value = res.ocr_lines_found.join('\n');
    }

    // Update Live Inspector Card & Raw Candidate Chips on Scan page
    updateInspector(dev);
    renderRawScanCandidates(res);

    const label = `${dev.manufacturer || ''} ${dev.model || 'Device'}`.trim();
    const methodLabel = res.detected_method || currentScanMode.toUpperCase();
    toast(`[${methodLabel}] Identified: ${label} (${sn || 'Select candidate below'})`, 'success');

    if (res.matched_asset) {
      updateInspector(res.matched_asset);
      fillForm(res.matched_asset);
      toast(`Found existing asset #${res.matched_asset.id} in inventory. Loaded current record.`, 'info');
      return;
    }

    // If already in inventory (fallback when serial extracted solely from OCR), load existing record
    if (sn) {
      try {
        const existing = await api(`/api/lookup?barcode=${encodeURIComponent(sn)}`);
        if (existing && existing.found && existing.asset) {
          toast(`Found existing asset #${existing.asset.id} in inventory. Loaded current record.`, 'info');
          updateInspector(existing.asset);
          fillForm(existing.asset);
        }
      } catch (e) {}
    }

  } catch (err) {
    console.error('Scan error:', err);
    toast('Scan failed: ' + (err.message || err), 'error');
  }
}

function renderRawScanCandidates(scanRes) {
  const sec = $('inspRawSection');
  const chips = $('inspRawChips');
  const badge = $('inspScanMethodBadge');
  if (!sec || !chips) return;

  const barcodes = (scanRes && scanRes.barcodes_found) || [];
  const ocrLines = (scanRes && scanRes.ocr_lines_found) || [];
  const combined = [];
  const seen = new Set();

  for (const val of [...barcodes, ...ocrLines]) {
    const clean = String(val || '').trim();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      combined.push(clean);
    }
    // Also extract individual alphanumeric serial-like tokens from multi-word lines
    const words = clean.split(/[\s,;|]+/);
    for (const w of words) {
      const tok = w.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9]+$/g, '');
      if (tok.length >= 5 && tok.length <= 32 && /[A-Za-z]/.test(tok) && /[0-9]/.test(tok) && !seen.has(tok)) {
        seen.add(tok);
        combined.push(tok);
      }
    }
  }

  if (combined.length === 0) {
    sec.style.display = 'none';
    chips.innerHTML = '';
    return;
  }

  if (badge) badge.textContent = (scanRes && scanRes.detected_method) || currentScanMode.toUpperCase();
  chips.innerHTML = combined.slice(0, 14).map(txt =>
    `<button type="button" class="scan-raw-chip" data-token="${escapeHtml(txt)}" title="Click to apply as Serial Number" onclick="applyDetectedSerialToken(this.dataset.token)">${escapeHtml(txt)}</button>`
  ).join('');
  sec.style.display = 'block';
}

function applyDetectedSerialToken(val) {
  const clean = parseScannedSerialPayload(val) || (val || '').trim();
  if (!clean) return;
  if ($('serial_number')) $('serial_number').value = clean;
  if ($('barcode')) $('barcode').value = clean;
  if ($('quickBarcodeInput')) $('quickBarcodeInput').value = clean;
  if ($('inspSerial')) $('inspSerial').textContent = clean;
  toast(`Applied "${clean}" as Serial Number`, 'success');
  fetchAndFillDeviceDetails(clean);
}

// Update Live Scan Inspector Card
function updateInspector(dev) {
  if (!dev) return;
  const emptyState = $('inspectorEmptyState');
  const activeContent = $('inspectorActiveContent');
  if (emptyState) emptyState.style.display = 'none';
  if (activeContent) activeContent.style.display = 'block';

  const schema = getCategoryFieldSchema(dev.asset_type || 'Laptop');
  const sn = dev.serial_number || dev.barcode || '';
  const title = ((dev.manufacturer ? dev.manufacturer + ' ' : '') + (dev.model || 'Hardware Device')).trim();
  if ($('inspDeviceTitle')) $('inspDeviceTitle').textContent = title;
  if ($('inspCategoryTitle')) $('inspCategoryTitle').textContent = dev.asset_type || 'Hardware Asset';
  if ($('inspSerial')) $('inspSerial').textContent = sn || '—';
  if ($('inspMfg')) $('inspMfg').textContent = dev.manufacturer || '—';
  if ($('inspModel')) $('inspModel').textContent = dev.model || '—';
  if ($('inspProductCode')) $('inspProductCode').textContent = dev.product_code || '—';
  if ($('inspCpuLabel')) $('inspCpuLabel').textContent = schema.cpu.label;
  if ($('inspCpu')) $('inspCpu').textContent = dev.cpu || '—';
  if ($('inspRowCpu')) $('inspRowCpu').style.display = schema.cpu.show ? 'flex' : 'none';
  if ($('inspRamLabel')) $('inspRamLabel').textContent = schema.ram.label;
  if ($('inspRam')) $('inspRam').textContent = dev.ram || '—';
  if ($('inspRowRam')) $('inspRowRam').style.display = schema.ram.show ? 'flex' : 'none';
  if ($('inspStorageLabel')) $('inspStorageLabel').textContent = schema.storage.label;
  if ($('inspStorage')) $('inspStorage').textContent = dev.storage || '—';
  if ($('inspRowStorage')) $('inspRowStorage').style.display = schema.storage.show ? 'flex' : 'none';
  if ($('inspOsLabel')) $('inspOsLabel').textContent = schema.os_name.label;
  if ($('inspOs')) $('inspOs').textContent = dev.os_name || '—';
  if ($('inspRowOs')) $('inspRowOs').style.display = schema.os_name.show ? 'flex' : 'none';
  if ($('inspNotesBox')) $('inspNotesBox').textContent = dev.notes || 'Identified with zero-API multi-brand engine.';

  const badge = $('inspectorConfidenceBadge');
  const badgeText = $('inspectorConfidenceText');
  if (badge && badgeText) {
    badge.style.display = 'inline-flex';
    badgeText.textContent = `${Math.round((dev.ai_confidence || 0.95) * 100)}% Match`;
  }

  const fullBox = $('inspFullInventoryDetails');
  if (fullBox) {
    if (dev.id) {
      const emp = dev.assigned_employee || {};
      const details = [
        ['cpu', schema.cpu.label, dev.cpu || dev.cpu_model],
        ['ram', schema.ram.label, dev.ram_size || dev.ram],
        ['storage', schema.storage.label, dev.storage_size || dev.storage],
        ['os_name', schema.os_name.label, dev.os_name],
        ['motherboard', schema.motherboard.label, [dev.motherboard_mfg, dev.motherboard_product].filter(Boolean).join(' ') || dev.motherboard],
        ['ip_address', schema.ip_address.label, dev.ip_address],
        ['mac_address', schema.mac_address.label, dev.mac_address],
      ].filter(([key, , value]) => schema[key].show && value);
      fullBox.style.display = 'block';
      fullBox.innerHTML = `
        <div style="font-weight:700; color:var(--primary); margin-bottom:6px;">Complete Registered Asset #${Number(dev.id)} Details</div>
        <div><strong>Hostname:</strong> ${escapeHtml(dev.device_name || dev.hostname || '—')} &bull; <strong>Status:</strong> ${escapeHtml(dev.status || 'Available')}</div>
        ${details.map(([key, label, value]) => `<div><strong>${escapeHtml(label)}:</strong> ${escapeHtml(value)}${key === 'motherboard' && dev.motherboard_serial && dev.motherboard_serial !== 'N/A' ? ` (S/N: ${escapeHtml(dev.motherboard_serial)})` : ''}</div>`).join('')}
        <div><strong>Assigned To:</strong> ${escapeHtml(dev.assigned_to || 'Unassigned')}${emp.designation ? ` (${escapeHtml(emp.designation)})` : ''} &bull; <strong>Dept:</strong> ${escapeHtml(dev.department || '—')}</div>
        <div><strong>Purchase &amp; Warranty:</strong> ${dev.purchase_price ? formatMoney(dev.purchase_price, dev.currency || 'INR') : '—'} &bull; Warranty: ${escapeHtml(dev.warranty_expiry || '—')}</div>
        <div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:8px;">
          <a href="/asset/${Number(dev.id)}" target="_blank" rel="noopener noreferrer" class="btn btn-primary btn-sm">Open Full Details Page</a>
          <a href="/api/assets/${Number(dev.id)}/label.png" class="btn btn-secondary btn-sm">Download Label PNG</a>
          <a href="/api/assets/${Number(dev.id)}/label.pdf" class="btn btn-secondary btn-sm">Download Label PDF</a>
        </div>
      `;
    } else {
      fullBox.style.display = 'none';
      fullBox.innerHTML = '';
    }
  }
}

function clearInspector() {
  const emptyState = $('inspectorEmptyState');
  const activeContent = $('inspectorActiveContent');
  const badge = $('inspectorConfidenceBadge');
  const rawSec = $('inspRawSection');
  const fullBox = $('inspFullInventoryDetails');
  if (emptyState) emptyState.style.display = 'block';
  if (activeContent) activeContent.style.display = 'none';
  if (badge) badge.style.display = 'none';
  if (rawSec) rawSec.style.display = 'none';
  if (fullBox) { fullBox.style.display = 'none'; fullBox.innerHTML = ''; }
}

// Auto-Fetch & Fill Specifications for Any Serial/Barcode
async function fetchAndFillDeviceDetails(serialOrBarcode, extraContextText = '') {
  const query = (serialOrBarcode || '').trim();
  if (!query) return;

  try {
    toast(`Looking up specifications for ${query}...`, 'info');
    const modelHint = $('model') ? $('model').value.trim() : '';

    const url = `/api/lookup?barcode=${encodeURIComponent(query)}&model=${encodeURIComponent(modelHint)}`;
    const data = await api(url);

    if (data.found && data.asset) {
      fillForm(data.asset);
      $('assetId').value = data.asset.id;
      if ($('formHeaderTitle')) $('formHeaderTitle').textContent = `Edit Asset #${data.asset.id}`;
      $('autoSource').style.display = 'flex';
      $('autoSourceText').textContent = `Existing asset record loaded (#${data.asset.id}) — Mode: Update`;
      updateInspector(data.asset);
      toast(`Existing asset #${data.asset.id} loaded and auto-filled!`, 'success');
      return;
    }

    let specs = data.suggested || { serial_number: query, barcode: query };

    // AI Multi-Brand Engine auto-enrichment
    if (!specs.cpu || !specs.manufacturer || !specs.model) {
      try {
        const inferText = [query, extraContextText, modelHint].filter(Boolean).join(' ');
        const aiRes = await api('/api/ai/infer', {
          method: 'POST',
          body: JSON.stringify({ barcode: query, text: inferText })
        });
        if (aiRes && aiRes.inferred) {
          for (const k of ['manufacturer', 'model', 'cpu', 'ram', 'storage', 'serial_number', 'product_code', 'asset_type', 'os_name']) {
            if (!specs[k] && aiRes.inferred[k]) {
              specs[k] = aiRes.inferred[k];
            }
          }
          specs.source = (specs.source || '') + ' + ' + (aiRes.inferred.source || 'AI Multi-Brand Engine');
        }
      } catch (e) {}
    }

    fillForm(specs);
    $('assetId').value = '';
    $('autoSource').style.display = 'flex';
    $('autoSourceText').textContent = `Auto-Enriched: ${specs.source || 'Serial & AI Engine'}`;
    updateInspector(specs);
    toast(`Details auto-filled for ${specs.manufacturer || 'Device'} (${specs.model || query})!`, 'success');
  } catch (err) {
    toast('Notice: ' + err.message, 'info');
  }
}

// Manual lookup trigger
async function lookupBarcode() {
  const serial = ($('serial_number') ? $('serial_number').value.trim() : '') ||
                 ($('quickBarcodeInput') ? $('quickBarcodeInput').value.trim() : '') ||
                 ($('barcode') ? $('barcode').value.trim() : '');

  if (!serial) {
    toast('Please enter or scan a Serial Number first', 'error');
    if ($('serial_number')) $('serial_number').focus();
    return;
  }

  if ($('serial_number')) $('serial_number').value = serial;
  if ($('barcode')) $('barcode').value = serial;
  await fetchAndFillDeviceDetails(serial);
}

// AI Spec Extractor for ALL brands
async function runAiInference() {
  const text = ($('aiTextInput') ? $('aiTextInput').value.trim() : '');
  const serial = ($('serial_number') ? $('serial_number').value.trim() : '') ||
                 ($('quickBarcodeInput') ? $('quickBarcodeInput').value.trim() : '');

  if (!text && !serial) {
    toast('Please enter model, sticker text, or serial number for AI extraction', 'error');
    if ($('aiTextInput')) $('aiTextInput').focus();
    return;
  }

  try {
    toast('AI analyzing device specs across multi-brand database...', 'info');
    const res = await api('/api/ai/infer', {
      method: 'POST',
      body: JSON.stringify({ text, barcode: serial })
    });

    if (res && res.inferred) {
      fillForm(res.inferred);
      $('autoSource').style.display = 'flex';
      $('autoSourceText').textContent = `AI Multi-Brand Engine (${res.inferred.source || 'Zero-API'})`;
      updateInspector(res.inferred);
      playBeep('success');
      toast(`AI auto-filled specs for ${res.inferred.manufacturer || 'Device'} (${res.inferred.model || 'Detected'})!`, 'success');
    }
  } catch (err) {
    toast('AI Extraction failed: ' + err.message, 'error');
  }
}

// Auto-Detect Local Ubuntu PC
async function autoDetectLocalHost() {
  try {
    toast('Scanning local Ubuntu hardware specs...', 'info');
    const res = await api('/api/detect/local');
    if (res && res.specs) {
      fillForm(res.specs);
      $('autoSource').style.display = 'flex';
      $('autoSourceText').textContent = res.specs.source || 'Detected from Ubuntu Host DMI & /proc';
      updateInspector(res.specs);
      playBeep('success');
      toast('Local Ubuntu PC specifications detected and filled!', 'success');
      switchView('register');
    }
  } catch (err) {
    toast('Failed to detect local specs: ' + err.message, 'error');
  }
}

// =============================================================================
// FORM HELPERS & CRUD OPERATIONS
// =============================================================================

const FORM_FIELDS = [
  'serial_number', 'device_name', 'product_code', 'asset_type', 'manufacturer', 'model',
  'motherboard', 'motherboard_mfg', 'motherboard_product', 'motherboard_serial',
  'cpu', 'ram', 'ram_vendor', 'ram_size', 'ram_serial',
  'storage', 'storage_vendor', 'storage_model', 'storage_serial', 'storage_size',
  'os_name', 'ip_address', 'mac_address',
  'assigned_to', 'assigned_employee_id', 'assigned_date',
  'department', 'location', 'status', 'notes',
  'deprecated_at', 'deprecation_reason',
  'invoice_number', 'purchase_date', 'vendor_name', 'vendor_details',
  'purchase_price', 'currency', 'warranty_months', 'warranty_expiry',
  'useful_life_years', 'salvage_value', 'depreciation_method',
  'bill_filename', 'bill_original_name', 'bill_mime_type', 'bill_details_json'
];

function getCurrencySymbol(currency) {
  const map = { INR: '₹', USD: '$', EUR: '€', GBP: '£' };
  return map[(currency || 'INR').toUpperCase()] || `${currency || ''} `;
}

function formatMoney(val, currency = 'INR') {
  if (val === null || val === undefined || val === '' || isNaN(Number(val))) return '—';
  const num = Number(val);
  const cur = (currency || 'INR').toUpperCase();
  const sym = getCurrencySymbol(cur);
  try {
    return sym + num.toLocaleString(cur === 'INR' ? 'en-IN' : 'en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2
    });
  } catch (e) {
    return `${sym}${num.toFixed(2)}`;
  }
}

function addMonthsIso(dateStr, months) {
  if (!dateStr || !months || months <= 0) return '';
  const parts = dateStr.split('-').map(Number);
  if (parts.length !== 3 || parts.some(isNaN)) return '';
  const d = new Date(Date.UTC(parts[0], parts[1] - 1 + Number(months), 1));
  const lastDay = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
  d.setUTCDate(Math.min(parts[2], lastDay));
  return d.toISOString().split('T')[0];
}

function computeClientDepreciation() {
  const priceRaw = $('purchase_price') ? $('purchase_price').value : '';
  const price = priceRaw !== '' ? parseFloat(priceRaw) : NaN;
  const pDate = $('purchase_date') ? $('purchase_date').value.trim() : '';
  const life = parseFloat($('useful_life_years')?.value || '3') || 3;
  const salvageRaw = parseFloat($('salvage_value')?.value || '0');
  const salvage = isNaN(salvageRaw) || salvageRaw < 0 ? 0 : salvageRaw;
  const method = $('depreciation_method')?.value || 'Straight-Line';
  const currency = $('currency')?.value || 'INR';

  if (isNaN(price) || price <= 0) {
    return { valid: false, currency };
  }

  const effSalvage = Math.min(salvage, price);
  let ageDays = 0;
  if (pDate) {
    const pd = new Date(`${pDate}T00:00:00Z`);
    const now = new Date();
    const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    if (!isNaN(pd.getTime())) {
      ageDays = Math.max(0, Math.floor((todayUtc - pd.getTime()) / 86400000));
    }
  }
  const ageYears = ageDays / 365.25;
  const depBase = Math.max(0, price - effSalvage);
  let currentVal = price;
  let annualDep = 0;

  if (method === 'Declining-Balance') {
    const rate = Math.min(1, 2 / Math.max(life, 0.5));
    currentVal = ageYears >= life ? effSalvage : Math.max(effSalvage, price * Math.pow(1 - rate, ageYears));
    annualDep = ageYears < life ? currentVal * rate : 0;
  } else {
    annualDep = depBase / Math.max(life, 0.25);
    const accumulated = Math.min(depBase, annualDep * ageYears);
    currentVal = Math.max(effSalvage, price - accumulated);
  }

  const loss = Math.max(0, price - currentVal);
  const pct = price > 0 ? (loss / price) * 100 : 0;
  return {
    valid: true,
    currency,
    price,
    currentVal: Math.round(currentVal * 100) / 100,
    loss: Math.round(loss * 100) / 100,
    pct: Math.round(pct * 10) / 10,
    annualDep: Math.round(annualDep * 100) / 100,
    ageYears: Math.round(ageYears * 100) / 100
  };
}

function getWarrantyBadgeHtml(status, expiry, daysRemaining) {
  if (!expiry && (!status || status === 'Unknown')) return '';
  if (status === 'Expired') {
    return `<span class="warranty-pill expired" title="Warranty expired on ${escapeHtml(expiry)}">Warranty Expired</span>`;
  }
  if (status === 'Expiring Soon') {
    return `<span class="warranty-pill expiring" title="Expires on ${escapeHtml(expiry)}">Expiring (${daysRemaining ?? 0}d)</span>`;
  }
  if (status === 'Active') {
    return `<span class="warranty-pill active" title="Valid till ${escapeHtml(expiry)}">Warranty Active</span>`;
  }
  return expiry ? `<span class="warranty-pill active">Till ${escapeHtml(expiry)}</span>` : '';
}

function onPurchaseOrWarrantyInput() {
  const pDate = $('purchase_date') ? $('purchase_date').value.trim() : '';
  const wMonths = parseInt($('warranty_months')?.value || '', 10);
  if (pDate && !isNaN(wMonths) && wMonths > 0 && $('warranty_expiry')) {
    $('warranty_expiry').value = addMonthsIso(pDate, wMonths);
  }
  updateLiveDepreciationPreview();
}

function updateLiveDepreciationPreview() {
  const dep = computeClientDepreciation();
  const disp = $('depreciated_value_display');
  const card = $('depreciationPreviewCard');

  if (!dep.valid) {
    if (disp) disp.value = '';
    if (card) card.style.display = 'none';
    return;
  }

  if (disp) disp.value = formatMoney(dep.currentVal, dep.currency);
  if (card) card.style.display = 'grid';

  if ($('depPreviewPrice')) $('depPreviewPrice').textContent = formatMoney(dep.price, dep.currency);
  if ($('depPreviewCurrent')) $('depPreviewCurrent').textContent = formatMoney(dep.currentVal, dep.currency);
  if ($('depPreviewLoss')) $('depPreviewLoss').textContent = `-${formatMoney(dep.loss, dep.currency)} (${dep.pct}%)`;
  if ($('depPreviewAnnual')) $('depPreviewAnnual').textContent = `${formatMoney(dep.annualDep, dep.currency)} / yr`;

  if ($('depPreviewWarranty')) {
    const exp = $('warranty_expiry')?.value.trim() || '';
    if (!exp) {
      $('depPreviewWarranty').textContent = 'Not set';
    } else {
      const expDate = new Date(`${exp}T00:00:00Z`);
      const now = new Date();
      const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
      const daysLeft = Math.floor((expDate.getTime() - todayUtc) / 86400000);
      let status = 'Active';
      if (daysLeft < 0) status = 'Expired';
      else if (daysLeft <= 30) status = 'Expiring Soon';
      $('depPreviewWarranty').innerHTML = `${escapeHtml(exp)} ${getWarrantyBadgeHtml(status, exp, daysLeft)}`;
    }
  }
}

function _parseBillDetailsSafe(raw) {
  if (!raw) return null;
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw;
  try {
    const p = JSON.parse(String(raw));
    return p && typeof p === 'object' && !Array.isArray(p) ? p : null;
  } catch (e) {
    return null;
  }
}

function renderScannedBillSummaryBox(details) {
  const box = $('billScannedPreviewBox');
  if (!box) return;
  const bd = _parseBillDetailsSafe(details);
  if (!bd) {
    box.style.display = 'none';
    box.innerHTML = '';
    return;
  }
  const cur = bd.currency || ($('currency')?.value || 'INR');
  const items = [];
  if (bd.invoice_number) items.push(['Invoice No.', bd.invoice_number]);
  if (bd.purchase_date) items.push(['Purchase Date', bd.purchase_date]);
  if (bd.vendor_name) items.push(['Vendor', bd.vendor_name]);
  if (bd.vendor_details) items.push(['Vendor Info', bd.vendor_details]);
  if (bd.buyer_name) items.push(['Billed To', bd.buyer_name]);
  if (bd.subtotal !== null && bd.subtotal !== undefined && bd.subtotal !== '') items.push(['Subtotal', formatMoney(bd.subtotal, cur)]);
  if (bd.tax_amount !== null && bd.tax_amount !== undefined && bd.tax_amount !== '') items.push(['Tax / GST', `${formatMoney(bd.tax_amount, cur)}${bd.tax_details ? ' (' + bd.tax_details + ')' : ''}`]);
  if (bd.discount_amount !== null && bd.discount_amount !== undefined && bd.discount_amount !== '') items.push(['Discount', formatMoney(bd.discount_amount, cur)]);
  if (bd.purchase_price !== null && bd.purchase_price !== undefined && bd.purchase_price !== '') items.push(['Grand Total', formatMoney(bd.purchase_price, cur)]);
  if (bd.payment_method) items.push(['Payment Mode', bd.payment_method]);
  if (bd.warranty_summary || bd.warranty_expiry || bd.warranty_months) {
    const wTxt = [bd.warranty_months ? `${bd.warranty_months} Months` : '', bd.warranty_expiry ? `Exp: ${bd.warranty_expiry}` : '', bd.warranty_summary].filter(Boolean).join(' • ');
    items.push(['Warranty', wTxt]);
  }
  const hwTxt = [bd.manufacturer, bd.model, bd.serial_number ? `S/N: ${bd.serial_number}` : '', bd.cpu, bd.ram, bd.storage].filter(Boolean).join(' • ');
  if (hwTxt) items.push(['Detected Hardware', hwTxt]);
  if (Array.isArray(bd.line_items) && bd.line_items.length) {
    items.push(['Line Items', `${bd.line_items.length} scanned item(s) — click View More to inspect`]);
  }
  if (!items.length) {
    box.style.display = 'none';
    box.innerHTML = '';
    return;
  }
  box.innerHTML = `
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px; gap:8px;">
      <strong style="font-size:12px; color:var(--text-main);">Scanned Invoice Details (${escapeHtml(bd.ai_source || 'AI Scanner')})</strong>
      <button type="button" class="btn-mini-action primary" onclick="openFormBillPreview()">View More</button>
    </div>
    <div class="bill-summary-grid">
      ${items.map(([k, v]) => `<div class="bill-kv"><span class="bill-k">${escapeHtml(k)}</span><span class="bill-v">${escapeHtml(String(v))}</span></div>`).join('')}
    </div>
  `;
  box.style.display = 'block';
}

function renderAttachedBillCard(bill) {
  const card = $('attachedBillCard');
  if (!card) return;
  const filename = bill && bill.bill_filename ? bill.bill_filename : '';
  if (!filename) {
    card.style.display = 'none';
    renderScannedBillSummaryBox(null);
    return;
  }
  const origName = bill.bill_original_name || filename;
  const mime = bill.bill_mime_type || '';
  const isPdf = mime.includes('pdf') || filename.toLowerCase().endsWith('.pdf');
  if ($('attachedBillTypeBadge')) $('attachedBillTypeBadge').textContent = isPdf ? 'PDF' : 'IMAGE';
  if ($('attachedBillName')) $('attachedBillName').textContent = origName;
  const bd = _parseBillDetailsSafe(bill.bill_details || bill.bill_details_json || $('bill_details_json')?.value);
  const srcLabel = bill.ai_source || (bd && bd.ai_source) || '';
  if ($('attachedBillMeta')) $('attachedBillMeta').textContent = srcLabel ? `Scanned via ${srcLabel}` : 'Attached to asset record';
  card.style.display = 'flex';
  renderScannedBillSummaryBox(bd);
}

function setBillStatusBanner(mode, text) {
  const el = $('billStatusBanner');
  if (!el) return;
  if (!text) {
    el.style.display = 'none';
    el.textContent = '';
    return;
  }
  el.className = `bill-status-banner ${mode || 'loading'}`;
  el.textContent = text;
  el.style.display = 'flex';
}

async function handleBillFileSelect(event) {
  const file = event && event.target && event.target.files ? event.target.files[0] : null;
  if (!file) return;
  await analyzeAndAttachBill(file);
  event.target.value = '';
}

async function analyzeAndAttachBill(file) {
  if (!file) return;
  setBillStatusBanner('loading', `Reading "${file.name}" with AI to extract purchase date, vendor details, price, warranty & depreciation...`);

  try {
    const fd = new FormData();
    fd.append('file', file);
    const data = await uploadWithLiveProgress('/api/bills/analyze', fd, {
      onUploadProgress: (pct) => {
        setBillStatusBanner(
          'loading',
          pct < 100
            ? `Uploading "${file.name}" (${pct}%)...`
            : `Uploaded 100% — reading "${file.name}" with AI to extract purchase date, vendor details, price & warranty...`
        );
      }
    });

    const ext = data.extracted || {};
    const bill = data.bill || {};

    if ($('bill_filename')) $('bill_filename').value = bill.bill_filename || '';
    if ($('bill_original_name')) $('bill_original_name').value = bill.bill_original_name || file.name;
    if ($('bill_mime_type')) $('bill_mime_type').value = bill.bill_mime_type || '';
    const fullScanned = { ...ext, ai_source: ext.ai_source || data.ai_source || 'AI Bill Scanner' };
    if ($('bill_details_json')) $('bill_details_json').value = JSON.stringify(fullScanned);

    // Populate purchase, vendor, warranty, and depreciation inputs
    if (ext.invoice_number && $('invoice_number')) $('invoice_number').value = ext.invoice_number;
    if (ext.purchase_date && $('purchase_date')) $('purchase_date').value = ext.purchase_date;
    if (ext.vendor_name && $('vendor_name')) $('vendor_name').value = ext.vendor_name;
    if (ext.vendor_details && $('vendor_details')) $('vendor_details').value = ext.vendor_details;
    if (ext.currency && $('currency')) $('currency').value = ext.currency;
    if (ext.purchase_price !== null && ext.purchase_price !== undefined && $('purchase_price')) {
      $('purchase_price').value = ext.purchase_price;
    }
    if (ext.warranty_months !== null && ext.warranty_months !== undefined && $('warranty_months')) {
      $('warranty_months').value = ext.warranty_months;
    }
    if (ext.warranty_expiry && $('warranty_expiry')) $('warranty_expiry').value = ext.warranty_expiry;
    if (ext.useful_life_years && $('useful_life_years')) $('useful_life_years').value = ext.useful_life_years;

    // Optionally fill blank device specs from bill
    const fillDevice = $('billAutoFillDeviceSpecs') ? $('billAutoFillDeviceSpecs').checked : true;
    if (fillDevice) {
      for (const k of ['manufacturer', 'model', 'serial_number', 'asset_type', 'cpu', 'ram', 'storage']) {
        if (ext[k] && $(k) && !$(k).value.trim()) {
          $(k).value = ext[k];
        }
      }
      if ($('serial_number') && $('serial_number').value && $('barcode') && !$('barcode').value) {
        $('barcode').value = $('serial_number').value;
      }
      if (ext.notes_summary && $('notes') && !$('notes').value.trim()) {
        $('notes').value = ext.notes_summary;
      }
    }

    renderAttachedBillCard({ ...bill, ai_source: data.ai_source, bill_details: ext });
    updateLiveDepreciationPreview();

    const priceTxt = ext.purchase_price ? formatMoney(ext.purchase_price, ext.currency) : 'Price not found';
    setBillStatusBanner('success', `Bill read via ${data.ai_source}: ${ext.vendor_name || 'Vendor'} • ${priceTxt}${ext.purchase_date ? ' • ' + ext.purchase_date : ''}`);
    toast('Purchase bill read via AI and fields auto-filled!', 'success');
  } catch (err) {
    setBillStatusBanner('error', `Could not read bill: ${err.message}`);
    toast('Bill analysis failed: ' + err.message, 'error');
  }
}

function removeFormBill() {
  if ($('bill_filename')) $('bill_filename').value = '';
  if ($('bill_original_name')) $('bill_original_name').value = '';
  if ($('bill_mime_type')) $('bill_mime_type').value = '';
  if ($('bill_details_json')) $('bill_details_json').value = '';
  renderAttachedBillCard(null);
  setBillStatusBanner('', '');
  toast('Bill attachment removed from form (save asset to persist)', 'info');
}

let currentBillModalAssetId = null;

function _buildFullBillDetailsHtml(assetOrForm, rawDetails, extraOpts = {}) {
  const bd = _parseBillDetailsSafe(rawDetails) || {};
  const src = assetOrForm || {};
  const cur = bd.currency || src.currency || 'INR';
  const invoiceNo = src.invoice_number || bd.invoice_number || '';
  const pDate = src.purchase_date || bd.purchase_date || '';
  const vendorName = src.vendor_name || bd.vendor_name || '';
  const vendorDetails = src.vendor_details || bd.vendor_details || '';
  const price = src.purchase_price !== null && src.purchase_price !== undefined && src.purchase_price !== '' ? src.purchase_price : bd.purchase_price;
  const depVal = src.depreciated_value !== null && src.depreciated_value !== undefined && src.depreciated_value !== '' ? src.depreciated_value : bd.depreciated_value;
  const warMonths = src.warranty_months || bd.warranty_months || '';
  const warExpiry = src.warranty_expiry || bd.warranty_expiry || '';
  const lifeYrs = src.useful_life_years || bd.useful_life_years || '';
  const depMethod = src.depreciation_method || bd.depreciation_method || '';

  const rows = [];
  const pushRow = (label, val) => {
    if (val !== null && val !== undefined && String(val).trim() !== '') {
      rows.push([label, String(val).trim()]);
    }
  };
  pushRow('Invoice / Bill No.', invoiceNo);
  pushRow('Purchase Date', pDate);
  pushRow('Vendor / Seller', vendorName);
  pushRow('Vendor Details', vendorDetails);
  pushRow('Billed To / Buyer', bd.buyer_name);
  pushRow('Payment Mode', bd.payment_method);
  if (bd.subtotal !== null && bd.subtotal !== undefined && bd.subtotal !== '') pushRow('Subtotal', formatMoney(bd.subtotal, cur));
  if (bd.tax_amount !== null && bd.tax_amount !== undefined && bd.tax_amount !== '') {
    pushRow('Tax / GST', `${formatMoney(bd.tax_amount, cur)}${bd.tax_details ? ` (${bd.tax_details})` : ''}`);
  } else if (bd.tax_details) {
    pushRow('Tax Details', bd.tax_details);
  }
  if (bd.discount_amount !== null && bd.discount_amount !== undefined && bd.discount_amount !== '') pushRow('Discount', formatMoney(bd.discount_amount, cur));
  if (price !== null && price !== undefined && price !== '') pushRow('Grand Total / Purchase Price', formatMoney(price, cur));
  if (depVal !== null && depVal !== undefined && depVal !== '') {
    const depPct = src.depreciation_percent ? ` (-${src.depreciation_percent}%)` : '';
    pushRow('Current Depreciated Value', `${formatMoney(depVal, cur)}${depPct}`);
  }
  if (depMethod || lifeYrs) pushRow('Depreciation Method / Life', [depMethod, lifeYrs ? `${lifeYrs} yrs` : ''].filter(Boolean).join(' • '));
  pushRow('Warranty Period', warMonths ? `${warMonths} Months` : '');
  pushRow('Warranty Expiry', warExpiry);
  pushRow('Warranty Terms', bd.warranty_summary);
  pushRow('Detected Brand & Model', [bd.manufacturer || src.manufacturer, bd.model || src.model].filter(Boolean).join(' '));
  pushRow('Serial / Service Tag', bd.serial_number || src.serial_number);
  pushRow('Hardware on Invoice', [bd.cpu || src.cpu, bd.ram || src.ram, bd.storage || src.storage].filter(Boolean).join(' | '));
  pushRow('Bill Summary / Notes', bd.notes_summary);
  pushRow('AI Scanner Source', bd.ai_source ? `${bd.ai_source}${bd.scanned_at ? ' • ' + bd.scanned_at.slice(0, 19).replace('T', ' ') + ' UTC' : ''}` : '');

  const items = Array.isArray(bd.line_items) ? bd.line_items : [];
  const itemsHtml = items.length ? `
    <div style="margin-top: 12px;">
      <div style="font-size: 11.5px; font-weight: 700; text-transform: uppercase; color: var(--text-secondary); margin-bottom: 6px;">Scanned Line Items (${items.length})</div>
      <table class="bill-items-table">
        <thead><tr><th>Item Description</th><th style="text-align:center;">Qty</th><th style="text-align:right;">Unit</th><th style="text-align:right;">Total</th></tr></thead>
        <tbody>
          ${items.map(it => `
            <tr>
              <td>${escapeHtml(it.name || 'Item')}</td>
              <td style="text-align:center;">${escapeHtml(String(it.qty ?? 1))}</td>
              <td style="text-align:right;">${it.unit_price != null ? escapeHtml(formatMoney(it.unit_price, cur)) : '—'}</td>
              <td style="text-align:right; font-weight:600;">${it.total != null ? escapeHtml(formatMoney(it.total, cur)) : '—'}</td>
            </tr>
          `).join('')}
        </tbody>
      </table>
    </div>
  ` : '';

  const rawTextHtml = bd.raw_text ? `
    <details style="margin-top: 10px; font-size: 11.5px;">
      <summary style="cursor: pointer; font-weight: 600; color: var(--primary);">Show Raw Scanned Text</summary>
      <pre style="margin-top: 6px; padding: 8px; background: var(--bg-app); border: 1px solid var(--border-color); border-radius: 6px; white-space: pre-wrap; max-height: 150px; overflow: auto; font-size: 11px;">${escapeHtml(bd.raw_text)}</pre>
    </details>
  ` : '';

  const bannerHtml = extraOpts.scanning
    ? `<div class="bill-status-banner loading" style="margin-bottom:10px;">Scanning attached bill with AI to extract all details...</div>`
    : (extraOpts.error ? `<div class="bill-status-banner error" style="margin-bottom:10px;">${escapeHtml(extraOpts.error)}</div>` : '');

  if (!rows.length && !items.length) {
    return `${bannerHtml}<div style="padding: 16px; text-align: center; color: var(--text-secondary); font-size: 12.5px;">No scanned invoice fields recorded yet.${src.has_bill ? ' Click <strong>Rescan Bill with AI</strong> above to extract all bill details.' : ''}</div>`;
  }

  return `
    ${bannerHtml}
    <div style="font-size: 11.5px; font-weight: 700; text-transform: uppercase; color: var(--text-secondary); margin-bottom: 8px;">Scanned Invoice &amp; Purchase Details</div>
    <div class="bill-kv-list">
      ${rows.map(([k, v]) => `<div class="bill-kv-row"><span class="bill-kv-k">${escapeHtml(k)}</span><span class="bill-kv-v">${escapeHtml(v)}</span></div>`).join('')}
    </div>
    ${itemsHtml}
    ${rawTextHtml}
  `;
}

function openFormBillPreview() {
  const stored = $('bill_filename')?.value.trim() || '';
  if (!stored) return;
  const orig = $('bill_original_name')?.value.trim() || stored;
  const mime = $('bill_mime_type')?.value.trim() || '';
  const assetId = $('assetId')?.value.trim() || '';
  const url = assetId ? `/api/assets/${assetId}/bill` : `/api/bills/preview/${encodeURIComponent(stored)}`;
  const vendor = $('vendor_name')?.value.trim() || '';
  const price = $('purchase_price')?.value ? formatMoney($('purchase_price').value, $('currency')?.value || 'INR') : '';
  const sub = [orig, vendor, price].filter(Boolean).join(' • ');
  const formAsset = {
    id: assetId ? Number(assetId) : null,
    has_bill: true,
    invoice_number: $('invoice_number')?.value.trim() || '',
    purchase_date: $('purchase_date')?.value.trim() || '',
    vendor_name: vendor,
    vendor_details: $('vendor_details')?.value.trim() || '',
    purchase_price: $('purchase_price')?.value || '',
    currency: $('currency')?.value || 'INR',
    warranty_months: $('warranty_months')?.value || '',
    warranty_expiry: $('warranty_expiry')?.value || '',
    useful_life_years: $('useful_life_years')?.value || '',
    depreciation_method: $('depreciation_method')?.value || '',
    manufacturer: $('manufacturer')?.value.trim() || '',
    model: $('model')?.value.trim() || '',
    serial_number: $('serial_number')?.value.trim() || '',
  };
  openBillPreviewModal(url, 'Attached Purchase Bill & Scanned Details', sub, mime || orig, {
    asset: formAsset,
    billDetails: _parseBillDetailsSafe($('bill_details_json')?.value),
  });
}

function openBillPreviewModal(url, title, subtitle, mimeOrName = '', opts = {}) {
  const modal = $('billPreviewModal');
  const body = $('billPreviewBody');
  const detailsPanel = $('billPreviewDetailsPanel');
  if (!modal || !body) return;
  const asset = opts.asset || null;
  const billDetails = opts.billDetails || (asset && asset.bill_details) || null;
  currentBillModalAssetId = asset && asset.id ? Number(asset.id) : null;

  if ($('billPreviewTitle')) $('billPreviewTitle').textContent = title || 'Purchase Bill & Invoice Details';
  if ($('billPreviewSubtitle')) $('billPreviewSubtitle').textContent = subtitle || 'Purchase & Warranty Record';

  const dlLink = $('billPreviewDownloadLink');
  if (dlLink) {
    if (url) {
      dlLink.href = `${url}${url.includes('?') ? '&' : '?'}download=1`;
      dlLink.style.display = 'inline-flex';
    } else {
      dlLink.style.display = 'none';
    }
  }
  const rescanBtn = $('btnRescanBillModal');
  if (rescanBtn) {
    rescanBtn.style.display = (currentBillModalAssetId && url && isAdminOrAbove()) ? 'inline-flex' : 'none';
  }

  if (detailsPanel) {
    detailsPanel.innerHTML = _buildFullBillDetailsHtml(asset, billDetails, opts);
  }

  if (!url) {
    body.innerHTML = `<div style="text-align:center; color:var(--text-secondary); padding:28px; font-size:13px;">No physical bill file attached to this device.<br><span style="font-size:11.5px;">You can upload a bill PDF or photo inside <strong>Edit Asset</strong> to auto-scan and attach it.</span></div>`;
  } else {
    const isPdf = String(mimeOrName).toLowerCase().includes('pdf');
    if (isPdf) {
      body.innerHTML = `<iframe src="${escapeHtml(url)}" style="width: 100%; height: 64vh; border: none; border-radius: 4px; background: #fff;"></iframe>`;
    } else {
      body.innerHTML = `<img src="${escapeHtml(url)}" alt="Purchase Bill" style="max-width: 100%; max-height: 64vh; object-fit: contain; border-radius: 4px; box-shadow: var(--shadow-sm);">`;
    }
  }
  modal.classList.add('active');
}

async function openAssetBillDetailsModal(assetId) {
  let asset = allAssetsCache.find(a => Number(a.id) === Number(assetId));
  if (!asset) {
    try {
      const res = await api(`/api/assets/${assetId}/logs`);
      asset = res && res.asset ? res.asset : null;
    } catch (e) {}
  }
  if (!asset) {
    toast('Asset record not found', 'error');
    return;
  }
  const serialDisplay = asset.serial_number || asset.barcode || `#${asset.id}`;
  const sub = [asset.vendor_name, asset.purchase_date, asset.invoice_number ? `#${asset.invoice_number}` : ''].filter(Boolean).join(' • ');
  const url = asset.has_bill ? asset.bill_url : '';
  const mime = asset.bill_mime_type || asset.bill_original_name || '';

  const needsAutoScan = Boolean(asset.has_bill && !asset.bill_details && isAdminOrAbove());
  openBillPreviewModal(url, `Bill & Purchase Details — ${serialDisplay}`, sub, mime, {
    asset,
    billDetails: asset.bill_details,
    scanning: needsAutoScan,
  });

  if (needsAutoScan) {
    await rescanCurrentBillModal(true);
  }
}

async function rescanCurrentBillModal(silent = false) {
  if (!currentBillModalAssetId) return;
  const detailsPanel = $('billPreviewDetailsPanel');
  const btn = $('btnRescanBillModal');
  if (btn) btn.disabled = true;
  try {
    const res = await api(`/api/assets/${currentBillModalAssetId}/bill/rescan`, { method: 'POST' });
    if (res && res.asset) {
      const idx = allAssetsCache.findIndex(a => Number(a.id) === Number(currentBillModalAssetId));
      if (idx >= 0) allAssetsCache[idx] = res.asset;
      if (detailsPanel) {
        detailsPanel.innerHTML = _buildFullBillDetailsHtml(res.asset, res.bill_details || res.asset.bill_details);
      }
      if (!silent) toast('Bill rescanned and all details updated!', 'success');
      if (currentActiveView === 'inventory') loadAssets();
    }
  } catch (err) {
    if (detailsPanel) {
      const asset = allAssetsCache.find(a => Number(a.id) === Number(currentBillModalAssetId));
      detailsPanel.innerHTML = _buildFullBillDetailsHtml(asset, asset ? asset.bill_details : null, { error: `Scan warning: ${err.message}` });
    }
    if (!silent) toast(`Bill rescan failed: ${err.message}`, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function closeBillPreviewModal() {
  const modal = $('billPreviewModal');
  if (modal) modal.classList.remove('active');
  if ($('billPreviewBody')) $('billPreviewBody').innerHTML = '';
  if ($('billPreviewDetailsPanel')) $('billPreviewDetailsPanel').innerHTML = '';
  currentBillModalAssetId = null;
}

const CATEGORY_FIELD_SCHEMAS = {
  computing: {
    sectionTitle: '2. Computing Hardware Specifications',
    defaultLife: '3',
    device_name: { label: 'Device Name / Hostname', placeholder: 'e.g. zapoffice1, DESKTOP-PC' },
    cpu: { show: true, label: 'Processor (CPU)', shortLabel: 'CPU', placeholder: 'e.g. Intel Core i5-1135G7, Apple M2' },
    ram: { show: true, label: 'Memory (RAM)', shortLabel: 'RAM', placeholder: 'e.g. 16 GB DDR4, 8 GB Unified' },
    storage: { show: true, label: 'Storage Capacity (SSD/HDD)', shortLabel: 'Disk', placeholder: 'e.g. 512 GB NVMe SSD' },
    motherboard: { show: true, label: 'Motherboard / Mainboard', shortLabel: 'Board', placeholder: 'e.g. Dell Inc. 04HG7M, ASUS B550' },
    os_name: { show: true, label: 'Operating System', placeholder: 'e.g. Ubuntu 24.04 LTS, Windows 11 Pro, macOS Sonoma' },
    granular: true,
    ip_address: { show: true, label: 'IP Address', placeholder: 'e.g. 192.168.1.100' },
    mac_address: { show: true, label: 'MAC Address', placeholder: 'e.g. 00:1A:2B:3C:4D:5E' },
  },
  mobile: {
    sectionTitle: '2. Mobile Device Specifications',
    defaultLife: '2.5',
    device_name: { label: 'Device Name / Alias', placeholder: 'e.g. Alice-iPhone15, Tab-Sales01' },
    cpu: { show: true, label: 'Chipset / Processor', shortLabel: 'Chip', placeholder: 'e.g. Apple A17 Pro, Snapdragon 8 Gen 3' },
    ram: { show: true, label: 'Memory (RAM)', shortLabel: 'RAM', placeholder: 'e.g. 8 GB / 12 GB' },
    storage: { show: true, label: 'Internal Storage', shortLabel: 'Storage', placeholder: 'e.g. 256 GB / 512 GB' },
    motherboard: { show: false, label: 'Board', shortLabel: 'Board', placeholder: '' },
    os_name: { show: true, label: 'Mobile OS / Version', placeholder: 'e.g. iOS 18.1, Android 15, iPadOS 18' },
    granular: false,
    ip_address: { show: true, label: 'IMEI / Wi-Fi IP', placeholder: 'e.g. IMEI 3569... or 192.168.1.50' },
    mac_address: { show: true, label: 'Wi-Fi / Bluetooth MAC', placeholder: 'e.g. 00:1A:2B:3C:4D:5E' },
  },
  monitor: {
    sectionTitle: '2. Display & Monitor Specifications',
    defaultLife: '5',
    device_name: { label: 'Display / Desk Asset Label', placeholder: 'e.g. DESK-MON-01, DESIGN-4K' },
    cpu: { show: true, label: 'Screen Size & Resolution', shortLabel: 'Display', placeholder: 'e.g. 27" 4K UHD (3840x2160)' },
    ram: { show: true, label: 'Panel Type & Refresh Rate', shortLabel: 'Panel', placeholder: 'e.g. IPS Anti-Glare, 60Hz / 144Hz' },
    storage: { show: true, label: 'Ports & Connectivity', shortLabel: 'Ports', placeholder: 'e.g. USB-C 90W PD, HDMI 2.1, DisplayPort' },
    motherboard: { show: false, label: 'Board', shortLabel: 'Board', placeholder: '' },
    os_name: { show: false, label: 'Operating System', placeholder: '' },
    granular: false,
    ip_address: { show: false, label: 'IP Address', placeholder: '' },
    mac_address: { show: false, label: 'MAC Address', placeholder: '' },
  },
  network: {
    sectionTitle: '2. Network Hardware Specifications',
    defaultLife: '5',
    device_name: { label: 'Hostname / Rack Switch Name', placeholder: 'e.g. CORE-SW-01, HQ-FW-01' },
    cpu: { show: true, label: 'Ports & Interfaces', shortLabel: 'Ports', placeholder: 'e.g. 24x 1G PoE+ RJ45 + 4x 10G SFP+' },
    ram: { show: true, label: 'PoE Budget / Memory', shortLabel: 'PoE/Mem', placeholder: 'e.g. 370W PoE+ / 1 GB RAM' },
    storage: { show: true, label: 'Switching Capacity / Speed', shortLabel: 'Speed', placeholder: 'e.g. 176 Gbps / Wi-Fi 6E Tri-Band' },
    motherboard: { show: false, label: 'Board', shortLabel: 'Board', placeholder: '' },
    os_name: { show: true, label: 'Firmware / Network OS', placeholder: 'e.g. Cisco IOS XE 17.9, UniFi OS 4.0' },
    granular: false,
    ip_address: { show: true, label: 'Management IP Address', placeholder: 'e.g. 10.0.0.1' },
    mac_address: { show: true, label: 'Base MAC Address', placeholder: 'e.g. 00:1A:2B:3C:4D:5E' },
  },
  printer: {
    sectionTitle: '2. Printer & Scanner Specifications',
    defaultLife: '4',
    device_name: { label: 'Printer Name / Queue', placeholder: 'e.g. FLOOR2-LASERJET, ACCOUNTS-MFP' },
    cpu: { show: true, label: 'Printer Type & Output', shortLabel: 'Type', placeholder: 'e.g. Monochrome Laser MFP, Color InkTank' },
    ram: { show: true, label: 'Print Speed & Paper Size', shortLabel: 'Speed', placeholder: 'e.g. 40 ppm, Auto Duplex, A4/Legal' },
    storage: { show: true, label: 'Interface & Toner / Ink', shortLabel: 'Media', placeholder: 'e.g. USB + LAN + Wi-Fi, Toner HP 58A' },
    motherboard: { show: false, label: 'Board', shortLabel: 'Board', placeholder: '' },
    os_name: { show: false, label: 'Firmware', placeholder: '' },
    granular: false,
    ip_address: { show: true, label: 'Printer Network IP', placeholder: 'e.g. 192.168.1.210' },
    mac_address: { show: true, label: 'MAC Address', placeholder: 'e.g. 00:1A:2B:3C:4D:5E' },
  },
  audio: {
    sectionTitle: '2. Audio & Conference Specifications',
    defaultLife: '2',
    device_name: { label: 'Audio / Room Device Label', placeholder: 'e.g. CONF-ROOM-A, BT-HEADSET-04' },
    cpu: { show: true, label: 'Connectivity / Interface', shortLabel: 'Conn', placeholder: 'e.g. Bluetooth 5.3 + USB-C Dongle / 3.5mm' },
    ram: { show: true, label: 'Audio & Mic Features', shortLabel: 'Audio', placeholder: 'e.g. Active Noise Cancelling, OmniSound Mic' },
    storage: { show: true, label: 'Battery / Range / Accessories', shortLabel: 'Power', placeholder: 'e.g. 30h Battery, USB Charging Case' },
    motherboard: { show: false, label: 'Board', shortLabel: 'Board', placeholder: '' },
    os_name: { show: false, label: 'Firmware', placeholder: '' },
    granular: false,
    ip_address: { show: false, label: 'IP Address', placeholder: '' },
    mac_address: { show: true, label: 'Bluetooth MAC (Optional)', placeholder: 'e.g. 00:1A:2B:3C:4D:5E' },
  },
  peripheral: {
    sectionTitle: '2. Peripheral & Accessory Specifications',
    defaultLife: '2',
    device_name: { label: 'Asset / Desk Label', placeholder: 'e.g. KEY-ENG-05, MOUSE-02' },
    cpu: { show: true, label: 'Connection Type', shortLabel: 'Conn', placeholder: 'e.g. Wireless 2.4GHz + Bluetooth / Wired USB-C' },
    ram: { show: true, label: 'Key / Sensor / Spec Details', shortLabel: 'Spec', placeholder: 'e.g. Mechanical Brown Switch / 4000 DPI' },
    storage: { show: true, label: 'Compatibility & Power / Color', shortLabel: 'Details', placeholder: 'e.g. Windows/macOS, USB-C Rechargeable' },
    motherboard: { show: false, label: 'Board', shortLabel: 'Board', placeholder: '' },
    os_name: { show: false, label: 'OS Support', placeholder: '' },
    granular: false,
    ip_address: { show: false, label: 'IP Address', placeholder: '' },
    mac_address: { show: false, label: 'MAC Address', placeholder: '' },
  },
};

function getCategoryFieldSchema(category) {
  const c = String(category || 'Laptop').trim().toLowerCase();
  if (c === 'monitor') return CATEGORY_FIELD_SCHEMAS.monitor;
  if (c === 'network') return CATEGORY_FIELD_SCHEMAS.network;
  if (c === 'printer') return CATEGORY_FIELD_SCHEMAS.printer;
  if (c === 'phone' || c === 'tablet') return CATEGORY_FIELD_SCHEMAS.mobile;
  if (c === 'headphone' || c.includes('audio') || c.includes('conference')) return CATEGORY_FIELD_SCHEMAS.audio;
  if (c === 'keyboard' || c === 'mouse' || c === 'other') return CATEGORY_FIELD_SCHEMAS.peripheral;
  const base = CATEGORY_FIELD_SCHEMAS.computing;
  if (c === 'server') {
    return { ...base, sectionTitle: '2. Server & Rack Hardware Specifications', defaultLife: '5' };
  }
  if (c === 'desktop') {
    return { ...base, sectionTitle: '2. Desktop / Workstation Specifications', defaultLife: '4' };
  }
  return base;
}

function applyCategoryFieldSchema(category, isUserCategoryChange = false) {
  const schema = getCategoryFieldSchema(category);
  if ($('section2Title')) $('section2Title').textContent = schema.sectionTitle;

  if ($('label_device_name')) $('label_device_name').textContent = schema.device_name.label;
  if ($('device_name')) $('device_name').placeholder = schema.device_name.placeholder;

  for (const key of ['cpu', 'ram', 'storage', 'motherboard', 'os_name', 'ip_address', 'mac_address']) {
    const cfg = schema[key];
    const grp = $(`group_${key}`);
    const lbl = $(`label_${key}`);
    const inp = $(key);
    if (grp) grp.style.display = cfg.show ? 'block' : 'none';
    if (lbl && cfg.label) lbl.textContent = cfg.label;
    if (inp && cfg.placeholder !== undefined) inp.placeholder = cfg.placeholder;
  }

  if ($('group_os_name') && schema.os_name.show) {
    $('group_os_name').style.gridColumn = schema.motherboard.show ? 'span 2' : 'span 3';
  }
  if ($('groupGranularHardware')) {
    $('groupGranularHardware').style.display = schema.granular ? 'block' : 'none';
  }

  if (isUserCategoryChange && $('assetId') && !$('assetId').value.trim()) {
    if ($('useful_life_years') && schema.defaultLife) {
      $('useful_life_years').value = schema.defaultLife;
      updateLiveDepreciationPreview();
    }
  }
}

function onAssetCategoryChange(category) {
  applyCategoryFieldSchema(category, true);
}

function fillForm(data) {
  for (const f of FORM_FIELDS) {
    if ($(f)) {
      $(f).value = data[f] ?? '';
    }
  }

  // Sync barcode with serial_number
  const sn = data.serial_number || data.barcode || '';
  if ($('serial_number')) $('serial_number').value = sn;
  if ($('barcode')) $('barcode').value = sn;

  if (!data.status && $('status')) {
    $('status').value = 'Available';
  }
  if (!data.asset_type && $('asset_type')) {
    $('asset_type').value = 'Laptop';
  }
  applyCategoryFieldSchema(($('asset_type') && $('asset_type').value) || data.asset_type || 'Laptop', false);
  if (!data.currency && $('currency')) {
    $('currency').value = 'INR';
  }
  if ((data.useful_life_years === null || data.useful_life_years === undefined || data.useful_life_years === '') && $('useful_life_years')) {
    $('useful_life_years').value = getCategoryFieldSchema($('asset_type')?.value || 'Laptop').defaultLife || '3';
  }
  if ((data.salvage_value === null || data.salvage_value === undefined || data.salvage_value === '') && $('salvage_value')) {
    $('salvage_value').value = '0';
  }
  if (!data.depreciation_method && $('depreciation_method')) {
    $('depreciation_method').value = 'Straight-Line';
  }

  if ($('bill_details_json')) {
    $('bill_details_json').value = data.bill_details ? JSON.stringify(data.bill_details) : (data.bill_details_json || '');
  }
  renderAttachedBillCard(data.bill_filename ? data : null);
  setBillStatusBanner('', '');
  updateLiveDepreciationPreview();

  const matchedEmp = data.assigned_employee ||
    findEmployeeMatch(data.assigned_employee_id || data.assigned_to || '');
  if ($('formEmployeeSelect')) {
    $('formEmployeeSelect').value = matchedEmp && matchedEmp.id ? String(matchedEmp.id) : '';
  }
  renderEmployeePreviewCard($('formFetchedEmployeeCard'), matchedEmp);

  const isDep = (data.status === 'Deprecated' || data.status === 'Retired');
  if ($('groupDeprecatedAt')) $('groupDeprecatedAt').style.display = isDep ? 'block' : 'none';
  if ($('groupDeprecationReason')) $('groupDeprecationReason').style.display = isDep ? 'block' : 'none';
}

function clearForm() {
  $('assetForm').reset();
  $('assetId').value = '';
  $('barcode').value = '';
  if ($('assigned_employee_id')) $('assigned_employee_id').value = '';
  if ($('formEmployeeSelect')) $('formEmployeeSelect').value = '';
  renderEmployeePreviewCard($('formFetchedEmployeeCard'), null);
  if ($('bill_filename')) $('bill_filename').value = '';
  if ($('bill_original_name')) $('bill_original_name').value = '';
  if ($('bill_mime_type')) $('bill_mime_type').value = '';
  if ($('bill_details_json')) $('bill_details_json').value = '';
  if ($('formHeaderTitle')) $('formHeaderTitle').textContent = 'Register Asset';
  $('autoSource').style.display = 'none';
  if ($('status')) $('status').value = 'Available';
  if ($('asset_type')) $('asset_type').value = 'Laptop';
  if ($('currency')) $('currency').value = 'INR';
  if ($('useful_life_years')) $('useful_life_years').value = '3';
  if ($('salvage_value')) $('salvage_value').value = '0';
  if ($('depreciation_method')) $('depreciation_method').value = 'Straight-Line';
  if ($('groupDeprecatedAt')) $('groupDeprecatedAt').style.display = 'none';
  if ($('groupDeprecationReason')) $('groupDeprecationReason').style.display = 'none';
  applyCategoryFieldSchema('Laptop', false);
  renderAttachedBillCard(null);
  setBillStatusBanner('', '');
  updateLiveDepreciationPreview();
}

function showEmployeeInviteFeedback(notif) {
  if (!notif || typeof notif !== 'object') return;
  if (notif.email_status === 'queued') {
    toast(notif.message || `Email with password-setup link sent to ${notif.email_to}`, 'success');
  } else if (notif.email_status === 'smtp_not_configured' && notif.set_password_url) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(notif.set_password_url).catch(() => {});
    }
    toast(`Portal user '${notif.username}' ready (SMTP not configured in Settings). Setup link copied!`, 'info');
  } else if (notif.email_status === 'no_employee_email') {
    toast(notif.message || 'Employee has no email address for notifications.', 'info');
  }
}

// Save Asset (Create or Update)
async function saveAsset(e) {
  e.preventDefault();
  const id = $('assetId').value.trim();
  const payload = {};

  for (const f of FORM_FIELDS) {
    if ($(f)) {
      payload[f] = $(f).value.trim();
    }
  }

  // Ensure barcode & serial_number are synced
  const sn = payload.serial_number || $('barcode').value.trim();
  if (!sn) {
    toast('Serial Number / Service Tag is required', 'error');
    if ($('serial_number')) $('serial_number').focus();
    return;
  }
  payload.serial_number = sn;
  payload.barcode = sn;
  payload.barcode_format = 'CODE128';

  const submitBtn = (e && e.target && e.target.querySelector('button[type="submit"]')) || $('saveAssetBtn');
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.dataset.origText = submitBtn.innerHTML;
    submitBtn.innerHTML = `<span>Saving...</span>`;
  }

  try {
    let empNotif = null;
    if (id) {
      const res = await api(`/api/assets/${id}`, {
        method: 'PUT',
        body: JSON.stringify(payload)
      });
      empNotif = res && res.employee_notification;
      toast(`Asset #${id} updated successfully!`, 'success');
    } else {
      const res = await api('/api/assets', {
        method: 'POST',
        body: JSON.stringify(payload)
      });
      empNotif = res && res.employee_notification;
      toast(`Asset #${res.id} registered successfully!`, 'success');
      clearForm();
    }
    showEmployeeInviteFeedback(empNotif);
    loadStats();
    loadAssets();
    loadRecentAssets();
    switchView('inventory');
  } catch (err) {
    toast(err.message || 'Failed to save asset', 'error');
  } finally {
    if (submitBtn) {
      submitBtn.disabled = false;
      if (submitBtn.dataset.origText) {
        submitBtn.innerHTML = submitBtn.dataset.origText;
      }
    }
  }
}

// Delete Asset
async function deleteAsset(id, identifier) {
  if (!confirm(`Are you sure you want to permanently delete asset #${id} (${identifier})?`)) {
    return;
  }
  try {
    await api(`/api/assets/${id}`, { method: 'DELETE' });
    toast(`Asset #${id} deleted`, 'info');
    if ($('assetId').value === String(id)) {
      clearForm();
    }
    loadStats();
    loadAssets();
    loadRecentAssets();
  } catch (err) {
    toast('Delete failed: ' + err.message, 'error');
  }
}

function openDeleteAllAssetsModal() {
  if (!isSuperAdmin()) {
    toast('Super Admin access required to delete all devices', 'error');
    return;
  }
  const count = allAssetsCache.length || lastStatsTotal || 0;
  if ($('deleteAllAssetsWarning')) {
    $('deleteAllAssetsWarning').innerHTML = `<strong>Permanent Action:</strong> You are about to remove all <strong>${count}</strong> registered device(s) and their unreferenced bill files from the catalog.`;
  }
  if ($('deleteAllClearLogsCheckbox')) $('deleteAllClearLogsCheckbox').checked = false;
  if ($('deleteAllConfirmInput')) $('deleteAllConfirmInput').value = '';
  if ($('btnConfirmDeleteAllAssets')) $('btnConfirmDeleteAllAssets').disabled = true;
  if ($('deleteAllAssetsModal')) $('deleteAllAssetsModal').classList.add('active');
}

function closeDeleteAllAssetsModal() {
  if ($('deleteAllAssetsModal')) $('deleteAllAssetsModal').classList.remove('active');
}

function onDeleteAllConfirmInput(val) {
  const ok = (val || '').trim().toUpperCase() === 'DELETE ALL';
  if ($('btnConfirmDeleteAllAssets')) {
    $('btnConfirmDeleteAllAssets').disabled = !ok;
  }
}

async function confirmDeleteAllAssets(event) {
  if (event) event.preventDefault();
  if (!isSuperAdmin()) return;
  const confirm_text = $('deleteAllConfirmInput') ? $('deleteAllConfirmInput').value.trim() : '';
  const clear_logs = Boolean($('deleteAllClearLogsCheckbox') && $('deleteAllClearLogsCheckbox').checked);
  if (confirm_text.toUpperCase() !== 'DELETE ALL') {
    toast('Please type DELETE ALL to confirm', 'error');
    return;
  }
  const btn = $('btnConfirmDeleteAllAssets');
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/assets/delete-all', {
      method: 'POST',
      body: JSON.stringify({ confirm_text, clear_logs })
    });
    toast(res.message || 'All devices deleted', 'info');
    closeDeleteAllAssetsModal();
    if ($('assetId') && $('assetId').value) clearForm();
    await Promise.all([loadStats(), loadAssets(), loadRecentAssets()]);
  } catch (err) {
    toast('Bulk delete failed: ' + err.message, 'error');
    if (btn) btn.disabled = false;
  }
}

// Quick Status Update
async function updateStatus(id, newStatus) {
  try {
    await api(`/api/quick-status/${id}`, {
      method: 'POST',
      body: JSON.stringify({ status: newStatus })
    });
    toast(`Asset #${id} status changed to ${newStatus}`, 'success');
    loadStats();
    loadAssets();
    loadRecentAssets();
  } catch (err) {
    toast('Failed to change status', 'error');
  }
}

// Edit Asset
async function editAsset(id) {
  try {
    const data = await api(`/api/assets/${id}`);
    if (data && data.asset) {
      fillForm(data.asset);
      $('assetId').value = data.asset.id;
      if ($('formHeaderTitle')) $('formHeaderTitle').textContent = `Edit Asset #${data.asset.id}`;
      $('autoSource').style.display = 'flex';
      $('autoSourceText').textContent = `Editing Record #${data.asset.id} (${data.asset.manufacturer || ''} ${data.asset.model || ''})`;
      switchView('register');
      toast(`Loaded asset #${id} for editing`, 'info');
    }
  } catch (err) {
    toast('Could not load asset: ' + err.message, 'error');
  }
}

// =============================================================================
// KPI STATS & DASHBOARD RECENT ASSETS
// =============================================================================

// Load KPI Stats
async function loadStats() {
  try {
    const data = await api('/api/stats');
    const total = data.total ?? 0;
    const avail = data.available ?? 0;
    const assigned = data.assigned ?? 0;
    const repair = data.repair ?? 0;
    const retired = data.retired ?? 0;

    if ($('statTotal')) $('statTotal').textContent = total;
    loadConfigAlerts();
    if ($('sidebarAssetBadge')) $('sidebarAssetBadge').textContent = total;
    renderSidebarCategories(total, data.by_type || {});
    allOsVersionsCache = Array.isArray(data.os_versions) ? data.os_versions : Object.keys(data.by_os || {});
    populateOsVersionDropdown();
    if ($('statAvailable')) $('statAvailable').textContent = avail;
    if ($('statAssigned')) $('statAssigned').textContent = assigned;
    if ($('statRepair')) $('statRepair').textContent = repair;
    if ($('statRetired')) $('statRetired').textContent = retired;

    // Update Overview Card
    if ($('legendAvailable')) $('legendAvailable').textContent = avail;
    if ($('legendAssigned')) $('legendAssigned').textContent = assigned;
    if ($('legendRepair')) $('legendRepair').textContent = repair;
    if ($('legendRetired')) $('legendRetired').textContent = retired;

    if (total > 0) {
      if ($('segAvailable')) $('segAvailable').style.width = `${((avail / total) * 100).toFixed(1)}%`;
      if ($('segAssigned')) $('segAssigned').style.width = `${((assigned / total) * 100).toFixed(1)}%`;
      if ($('segRepair')) $('segRepair').style.width = `${((repair / total) * 100).toFixed(1)}%`;
      if ($('segRetired')) $('segRetired').style.width = `${((retired / total) * 100).toFixed(1)}%`;
    }

    // Update Financial & Warranty Strip
    const fin = data.financial || {};
    const finRow = $('dashboardFinancialRow');
    if (finRow) {
      if ((fin.priced_assets || 0) > 0 || (fin.warranty_active || 0) + (fin.warranty_expiring_soon || 0) + (fin.warranty_expired || 0) > 0) {
        finRow.style.display = 'grid';
        const cur = fin.currency || 'INR';
        if ($('statTotalPurchase')) $('statTotalPurchase').textContent = formatMoney(fin.total_purchase_value || 0, cur);
        if ($('statTotalCurrentVal')) $('statTotalCurrentVal').textContent = formatMoney(fin.total_current_value || 0, cur);
        if ($('statTotalDepreciation')) $('statTotalDepreciation').textContent = `-${formatMoney(fin.total_depreciation || 0, cur)}`;
        if ($('statWarrantySummary')) {
          $('statWarrantySummary').innerHTML = `
            <span style="color:#065F46;">${fin.warranty_active || 0} Active</span> &bull;
            <span style="color:#92400E;">${fin.warranty_expiring_soon || 0} Expiring</span> &bull;
            <span style="color:#991B1B;">${fin.warranty_expired || 0} Expired</span>
          `;
        }
      } else {
        finRow.style.display = 'none';
      }
    }
  } catch (e) {}
}

// Load Recent Assets for Dashboard View
async function loadRecentAssets() {
  const tbody = $('dashboardRecentTableBody');
  if (!tbody) return;

  try {
    const data = await api('/api/assets?q=&status=All&type=All&sort=desc&page=1&per_page=6');
    const assets = (data && data.assets) ? data.assets.slice(0, 6) : [];

    if (assets.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="5" style="text-align: center; padding: 24px; color: var(--text-secondary);">
            ${isAdminOrAbove()
              ? 'No assets registered yet. <a href="#register" onclick="switchView(\'register\')" style="color: var(--primary); font-weight: 500; text-decoration: none;">Register first asset &rarr;</a>'
              : 'No IT assets are currently assigned to your account.'}
          </td>
        </tr>
      `;
      return;
    }

    tbody.innerHTML = '';
    const assetsFrag = document.createDocumentFragment();
    for (const a of assets) {
      const tr = document.createElement('tr');
      let badgeClass = 'available';
      const st = (a.status || 'Available').toLowerCase();
      if (st.includes('assigned')) badgeClass = 'assigned';
      else if (st.includes('repair')) badgeClass = 'repair';
      else if (st.includes('retired')) badgeClass = 'retired';

      const serialDisplay = a.serial_number || a.barcode || '—';
      const osIcon = getOsIconSvg(a.os_name);

      tr.innerHTML = `
        <td>
          <span class="code-badge" style="cursor: pointer;" onclick="openDeviceHistoryModal(${Number(a.id)})" title="View device details">${escapeHtml(serialDisplay)}</span>
        </td>
        <td style="cursor: pointer;" onclick="openDeviceHistoryModal(${Number(a.id)})" title="View device details">
          <div style="font-weight: 600; color: var(--text-main); font-size: 13px;">${escapeHtml(a.manufacturer || '')} ${escapeHtml(a.model || '')}</div>
          ${a.os_name ? `<div style="font-size: 11px; color: var(--text-secondary); margin-top: 2px; display: flex; align-items: center;">${osIcon}<span>${escapeHtml(a.os_name)}</span></div>` : ''}
        </td>
        <td><span style="font-size: 12px; color: var(--text-secondary);">${escapeHtml(a.asset_type || 'Device')}</span></td>
        <td>
          <span class="badge-status ${badgeClass}">
            <span class="dot"></span> ${escapeHtml(a.status || 'Available')}
          </span>
        </td>
        <td>
          <div style="display: flex; gap: 6px;">
            <button class="btn btn-secondary btn-sm" onclick="openDeviceHistoryModal(${Number(a.id)})"><span>View</span></button>
            ${isAdminOrAbove() ? `<button class="btn btn-secondary btn-sm" onclick="editAsset(${Number(a.id)})"><span>Edit</span></button>` : ''}
          </div>
        </td>
      `;
      assetsFrag.appendChild(tr);
    }
    tbody.appendChild(assetsFrag);
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color: var(--danger-text);">Failed to load recent assets</td></tr>`;
  }
}

// =============================================================================
// INVENTORY TABLE VIEW
// =============================================================================

async function loadAssets() {
  const q = $('searchInput') ? $('searchInput').value.trim() : '';
  const status = currentFilter;
  const type = currentType;
  const os = currentOs;
  const osVersion = currentOsVersion;

  const url = `/api/assets?q=${encodeURIComponent(q)}&status=${encodeURIComponent(status)}&type=${encodeURIComponent(type)}&os=${encodeURIComponent(os)}&os_version=${encodeURIComponent(osVersion)}&sort_by=${encodeURIComponent(currentInventorySortBy)}&sort=${encodeURIComponent(currentInventorySortDir)}&page=${currentInventoryPage}&per_page=${currentInventoryPerPage}`;

  try {
    const data = await api(url);
    const tbody = $('inventoryTableBody');
    if (!tbody) return;
    tbody.innerHTML = '';

    const assets = data.assets || [];
    allAssetsCache = assets;
    const filteredTotal = data.filtered_total !== undefined ? data.filtered_total : (data.total || assets.length);
    if ($('inventoryCount')) {
      $('inventoryCount').textContent = `Showing ${assets.length} of ${filteredTotal} assets`;
    }
    if (typeof renderInventoryPagination === 'function') {
      renderInventoryPagination(data);
    }

    if (assets.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="11" style="text-align:center; padding: 40px; color: var(--text-secondary);">
            No matching IT assets found. Scan a serial label or auto-detect this Ubuntu machine to get started!
          </td>
        </tr>
      `;
      if (typeof syncBulkActionBar === 'function') syncBulkActionBar();
      return;
    }

    const assetsFrag = document.createDocumentFragment();
    for (const a of assets) {
      const tr = document.createElement('tr');

      let badgeClass = 'available';
      const st = (a.status || 'Available').toLowerCase();
      if (st.includes('assigned')) badgeClass = 'assigned';
      else if (st.includes('repair')) badgeClass = 'repair';
      else if (st.includes('retired') || st.includes('deprecated')) badgeClass = 'deprecated';

      const serialDisplay = a.serial_number || a.barcode || '—';
      const osIcon = getOsIconSvg(a.os_name);

      // Build Hardware Specs cleanly according to asset category
      const catSchema = getCategoryFieldSchema(a.asset_type);
      const hasSpecs = Boolean(
        (catSchema.cpu.show && a.cpu && a.cpu.trim() && a.cpu !== '—') ||
        (catSchema.ram.show && ((a.ram && a.ram.trim() && a.ram !== '—') || (a.ram_size && a.ram_size.trim()))) ||
        (catSchema.storage.show && ((a.storage && a.storage.trim() && a.storage !== '—') || (a.storage_size && a.storage_size.trim()))) ||
        (catSchema.motherboard.show && ((a.motherboard && a.motherboard.trim() && a.motherboard !== '—') || (a.motherboard_product && a.motherboard_product.trim())))
      );

      let specsHtml = '';
      if (!hasSpecs) {
        specsHtml = `<div class="hw-spec-none">No ${escapeHtml(a.asset_type || 'device')} specs recorded</div>`;
      } else {
        specsHtml = `<div class="hw-specs-container">`;
        if (catSchema.cpu.show && a.cpu && a.cpu.trim() && a.cpu !== '—') {
          const cpuPrefix = catSchema.cpu.shortLabel && catSchema.cpu.shortLabel !== 'CPU'
            ? `<strong>${escapeHtml(catSchema.cpu.shortLabel)}:</strong> `
            : `<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2" style="display:inline-block; vertical-align:-1px; margin-right:3px;"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/><line x1="20" y1="9" x2="23" y2="9"/><line x1="20" y1="14" x2="23" y2="14"/><line x1="1" y1="9" x2="4" y2="9"/><line x1="1" y1="14" x2="4" y2="14"/></svg>`;
          specsHtml += `<div class="hw-spec-cpu" title="${escapeHtml(catSchema.cpu.label)}: ${escapeHtml(a.cpu)}">${cpuPrefix}${escapeHtml(a.cpu)}</div>`;
        }
        const ramVal = (a.ram_size || a.ram || '').trim();
        if (catSchema.ram.show && ramVal && ramVal !== '—') {
          const ramLbl = catSchema.ram.shortLabel || 'RAM';
          specsHtml += `
            <div class="hw-spec-line" title="${escapeHtml(catSchema.ram.label)}: ${escapeHtml(ramVal)}">
              <strong>${escapeHtml(ramLbl)}:</strong> <span>${escapeHtml(ramVal)}</span>${a.ram_vendor ? ` <span class="hw-vendor">[${escapeHtml(a.ram_vendor)}]</span>` : ''}${a.ram_serial && a.ram_serial !== 'N/A' ? ` <span class="hw-serial" title="S/N: ${escapeHtml(a.ram_serial)}">S/N: ${escapeHtml(a.ram_serial)}</span>` : ''}
            </div>
          `;
        }
        const diskVal = (a.storage || a.storage_size || '').trim();
        if (catSchema.storage.show && diskVal && diskVal !== '—') {
          const stLbl = catSchema.storage.shortLabel || 'Disk';
          specsHtml += `
            <div class="hw-spec-line" title="${escapeHtml(catSchema.storage.label)}: ${escapeHtml(diskVal)}">
              <strong>${escapeHtml(stLbl)}:</strong> <span>${escapeHtml(diskVal)}</span>${a.storage_vendor ? ` <span class="hw-vendor">[${escapeHtml(a.storage_vendor)}]</span>` : ''}${a.storage_serial && a.storage_serial !== 'N/A' ? ` <span class="hw-serial" title="S/N: ${escapeHtml(a.storage_serial)}">S/N: ${escapeHtml(a.storage_serial)}</span>` : ''}
            </div>
          `;
        }
        const boardVal = ([a.motherboard_mfg, a.motherboard_product].filter(Boolean).join(' ') || a.motherboard || '').trim();
        if (catSchema.motherboard.show && boardVal && boardVal !== '—') {
          specsHtml += `
            <div class="hw-spec-line" title="Board: ${escapeHtml(boardVal)}">
              <strong>${escapeHtml(catSchema.motherboard.shortLabel || 'Board')}:</strong> <span>${escapeHtml(boardVal)}</span>${a.motherboard_serial && a.motherboard_serial !== 'N/A' ? ` <span class="hw-serial" title="S/N: ${escapeHtml(a.motherboard_serial)}">S/N: ${escapeHtml(a.motherboard_serial)}</span>` : ''}
            </div>
          `;
        }
        specsHtml += `</div>`;
      }

      const hasPurchase = a.purchase_price !== null && a.purchase_price !== undefined && a.purchase_price !== '';
      const cur = a.currency || 'INR';
      const depValHtml = hasPurchase
        ? `<div style="font-weight: 700; font-size: 12.5px; color: var(--text-main);" title="Purchase Cost">Cost: ${formatMoney(a.purchase_price, cur)}</div>
           <div style="font-size: 11px; font-weight: 600; color: var(--primary);" title="Current Depreciated Value">Dep: ${formatMoney(a.depreciated_value ?? a.purchase_price, cur)}${a.depreciation_percent ? ` <span style="color:#D97706;">(-${a.depreciation_percent}%)</span>` : ''}</div>`
        : `<span style="color: var(--text-muted); font-size: 11.5px;">No price</span>`;
      const vendorLine = [a.vendor_name, a.purchase_date].filter(Boolean).join(' • ');
      const warBadge = getWarrantyBadgeHtml(a.warranty_status, a.warranty_expiry, a.warranty_days_remaining);
      const hasBillOrFinance = Boolean(a.has_bill || hasPurchase || a.vendor_name || a.invoice_number || a.warranty_expiry || a.bill_details);
      const billBtnHtml = a.has_bill
        ? `<button type="button" class="btn-bill-mini" onclick="openAssetBillDetailsModal(${a.id})" title="View scanned bill & invoice photo/PDF">Bill</button>`
        : '';
      const billViewMoreHtml = hasBillOrFinance
        ? `<button type="button" class="btn-mini-action primary" onclick="openAssetBillDetailsModal(${a.id})" title="View all scanned bill, vendor, tax, warranty & line-item details">View More</button>`
        : '';

      const isChecked = selectedAssetIds.has(Number(a.id));
      const syncHtml = typeof formatHeartbeatBadge === 'function' ? formatHeartbeatBadge(a.last_seen_at) : '';
      const handoverHtml = a.assigned_to
        ? (a.handover_accepted_at
          ? `<div style="font-size:10.5px; color: var(--success-text); font-weight:600; margin-top:2px;">&#10003; Handover Signed</div>`
          : `<div style="font-size:10.5px; color: var(--warning-text); margin-top:2px;">Handover Pending</div>`)
        : '';
      const repairBadgeHtml = (a.open_repair_count || 0) > 0
        ? `<span style="display:inline-block; margin-top:3px; padding:1px 6px; border-radius:999px; font-size:10px; font-weight:600; background:var(--warning-bg); color:var(--warning-text); border:1px solid var(--warning-border);">${a.open_repair_count} Open Repair</span>`
        : ((a.total_repair_cost || 0) > 0 ? `<div style="font-size:10.5px; color:var(--text-secondary);">Repairs: ${formatMoney(a.total_repair_cost, a.currency || 'INR')}</div>` : '');

      tr.innerHTML = `
        <td style="text-align: center;"><input type="checkbox" class="asset-row-checkbox" data-id="${a.id}" ${isChecked ? 'checked' : ''} onchange="toggleAssetRowSelection(${a.id}, this.checked)"></td>
        <td class="inv-col-id" style="font-weight: 600; color: var(--text-secondary); font-size: 12px; text-align: center;">#${a.id}</td>
        <td class="inv-col-serial">
          <span class="serial-badge">${escapeHtml(serialDisplay)}</span>
          ${a.device_name ? `<div class="device-hostname"><svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" style="display:inline-block; vertical-align:-1px; margin-right:3px;"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>${escapeHtml(a.device_name)}</div>` : ''}
          ${a.product_code ? `<div class="device-subinfo">${escapeHtml(a.product_code)}</div>` : ''}
        </td>
        <td class="inv-col-device">
          <div class="device-model-name">${escapeHtml(a.manufacturer || '')} ${escapeHtml(a.model || '')}</div>
          <div class="device-category">${escapeHtml(a.asset_type || 'Device')}</div>
        </td>
        <td class="inv-col-os">
          ${catSchema.os_name.show && a.os_name ? `
            <div class="badge-os" title="${escapeHtml(a.os_name)}">
              <span class="os-icon">${osIcon}</span>
              <span class="os-text">${escapeHtml(a.os_name)}</span>
            </div>
          ` : `
            ${catSchema.os_name.show ? '<span style="color: var(--text-muted); font-size: 12px;">—</span>' : ''}
          `}
        </td>
        <td class="inv-col-mac">
          ${catSchema.mac_address.show && a.mac_address ? `<div class="mac-badge">${escapeHtml(a.mac_address)}</div>` : ''}
          ${catSchema.ip_address.show && a.ip_address ? `<div class="ip-label"><svg viewBox="0 0 24 24" width="11" height="11" fill="none" stroke="currentColor" stroke-width="2" style="display:inline-block; vertical-align:-1px; margin-right:3px;"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>${escapeHtml(a.ip_address)}</div>` : ''}
          ${syncHtml}
        </td>
        <td class="inv-col-specs">
          ${specsHtml}
          ${Array.isArray(a.installed_software_list) && a.installed_software_list.length ? `<div style="margin-top:4px;"><button type="button" class="btn-mini-action primary" onclick="openInstalledSwModal(${a.id})" title="View detected installed software">${a.installed_software_list.length} Installed Apps</button></div>` : ''}
        </td>
        <td class="inv-col-assign">
          <div class="assign-name">${escapeHtml(a.assigned_to || 'Unassigned')}</div>
          ${a.assigned_employee && a.assigned_employee.designation ? `<div style="font-size: 11px; color: var(--text-main); font-weight: 500;">${escapeHtml(a.assigned_employee.designation)}</div>` : ''}
          <div class="assign-dept">${escapeHtml(a.department || '')}${a.location ? ' • ' + escapeHtml(a.location) : ''}</div>
          ${a.assigned_to && a.assigned_date ? `<div style="font-size: 10.5px; color: var(--text-secondary); margin-top: 1px;">Assigned: ${escapeHtml(a.assigned_date)}</div>` : ''}
          ${handoverHtml}
          <div class="assign-inline-actions">
            ${a.assigned_to ? `
              <button type="button" class="btn-mini-action primary" onclick="openEmployeeDetailFromAsset(${a.id})" title="View employee email, designation, assign date & devices">View More</button>
              <button type="button" class="btn-mini-action primary" onclick="openHandoverModal(${a.id})" title="Accept handover or download Handover PDF">Handover</button>
              ${isAdminOrAbove() ? `<button type="button" class="btn-mini-action danger" data-id="${a.id}" data-emp="${escapeHtml(a.assigned_to)}" data-serial="${escapeHtml(serialDisplay)}" onclick="directDeassignAsset(Number(this.dataset.id), this.dataset.emp, this.dataset.serial)" title="Deassign device back to Available">Deassign</button>` : ''}
            ` : (isAdminOrAbove() ? `
              <button type="button" class="btn-mini-action primary" onclick="openAssignModalForAsset(${a.id})" title="Assign device directly to an employee">Assign</button>
            ` : '')}
          </div>
        </td>
        <td class="inv-col-value">
          ${depValHtml}
          ${vendorLine ? `<div style="font-size: 10.5px; color: var(--text-secondary); margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 155px;" title="${escapeHtml(vendorLine)}">${escapeHtml(vendorLine)}</div>` : ''}
          ${(warBadge || billBtnHtml || billViewMoreHtml) ? `<div style="display: flex; align-items: center; gap: 4px; flex-wrap: wrap; margin-top: 3px;">${warBadge}${billBtnHtml}${billViewMoreHtml}</div>` : ''}
          ${repairBadgeHtml}
        </td>
        <td class="inv-col-status" style="text-align: center;">
          <span class="badge-status ${badgeClass}">
            <span class="dot"></span> ${escapeHtml(a.status || 'Available')}
          </span>
        </td>
        <td class="inv-col-actions" style="text-align: right; white-space: nowrap;">
          <div class="table-action-group">
            <button class="btn btn-secondary btn-sm" onclick="openSingleQrLabel(${a.id})" title="Print QR Asset Sticker">
              <span>QR</span>
            </button>
            <button class="btn btn-secondary btn-sm" onclick="openDeviceHistoryModal(${a.id})" title="View complete lifecycle history and audit trail">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width: 12px; height: 12px;"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
              <span>History</span>
            </button>
            ${isAdminOrAbove() ? `
              <button class="btn btn-secondary btn-sm" onclick="openRepairModal(${a.id})" title="Log / View Maintenance & Repair Tickets">
                <span>Repair</span>
              </button>
              <button class="btn btn-secondary btn-sm" onclick="editAsset(${a.id})" title="Edit details">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width: 12px; height: 12px;"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path></svg>
                <span>Edit</span>
              </button>
              <select class="form-control action-status-select" data-id="${a.id}" data-serial="${escapeHtml(serialDisplay)}" data-label="${escapeHtml(a.manufacturer || '')} ${escapeHtml(a.model || '')}" onchange="handleActionStatusChange(Number(this.dataset.id), this.value, this.dataset.serial, this.dataset.label)">
                <option value="" disabled selected>Status…</option>
                <option value="Available">Available</option>
                <option value="Assigned">Assigned</option>
                <option value="In Repair">In Repair</option>
                <option value="Retired">Retired</option>
                <option value="Deprecated">Deprecated…</option>
              </select>
            ` : ''}
            ${isSuperAdmin() ? `
              <button class="btn btn-danger btn-sm action-delete-btn" data-id="${a.id}" data-serial="${escapeHtml(serialDisplay)}" onclick="deleteAsset(this.dataset.id, this.dataset.serial)" title="Delete">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width: 12px; height: 12px;"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
              </button>
            ` : ''}
          </div>
        </td>
      `;
      assetsFrag.appendChild(tr);
    }
    tbody.appendChild(assetsFrag);
    if (typeof syncBulkActionBar === 'function') syncBulkActionBar();
    if (typeof syncInventoryStickyScrollbar === 'function') requestAnimationFrame(syncInventoryStickyScrollbar);
  } catch (err) {}
}

let _stickyScrollInitialized = false;
let _stickyScrollSyncLock = false;

function syncInventoryStickyScrollbar() {
  const container = $('inventoryTableContainer');
  const stickyBar = $('inventoryStickyHScroll');
  const spacer = $('inventoryStickyHScrollSpacer');
  if (!container || !stickyBar || !spacer) return;

  const rect = container.getBoundingClientRect();
  const isVisibleOnPage = container.offsetParent !== null && rect.width > 0 && rect.bottom > 64 && rect.top < window.innerHeight;
  const overflow = container.scrollWidth - container.clientWidth;

  if (isVisibleOnPage && overflow > 2) {
    spacer.style.width = `${container.scrollWidth}px`;
    stickyBar.style.left = `${Math.max(0, Math.round(rect.left))}px`;
    stickyBar.style.width = `${Math.max(120, Math.round(rect.width))}px`;
    stickyBar.style.display = 'block';
    container.classList.add('has-sticky-hscroll');
    if (stickyBar.scrollLeft !== container.scrollLeft) {
      _stickyScrollSyncLock = true;
      stickyBar.scrollLeft = container.scrollLeft;
      _stickyScrollSyncLock = false;
    }
  } else {
    stickyBar.style.display = 'none';
    container.classList.remove('has-sticky-hscroll');
  }
}

function initInventoryStickyScrollbar() {
  if (_stickyScrollInitialized) return;
  const container = $('inventoryTableContainer');
  const stickyBar = $('inventoryStickyHScroll');
  if (!container || !stickyBar) return;
  _stickyScrollInitialized = true;

  container.addEventListener('scroll', () => {
    if (_stickyScrollSyncLock) return;
    _stickyScrollSyncLock = true;
    stickyBar.scrollLeft = container.scrollLeft;
    requestAnimationFrame(() => { _stickyScrollSyncLock = false; });
  }, { passive: true });

  stickyBar.addEventListener('scroll', () => {
    if (_stickyScrollSyncLock) return;
    _stickyScrollSyncLock = true;
    container.scrollLeft = stickyBar.scrollLeft;
    requestAnimationFrame(() => { _stickyScrollSyncLock = false; });
  }, { passive: true });

  if (typeof ResizeObserver === 'function') {
    const ro = new ResizeObserver(() => syncInventoryStickyScrollbar());
    ro.observe(container);
    const tbl = container.querySelector('table');
    if (tbl) ro.observe(tbl);
  }
  window.addEventListener('scroll', () => syncInventoryStickyScrollbar(), { passive: true });
  window.addEventListener('resize', () => syncInventoryStickyScrollbar(), { passive: true });
  syncInventoryStickyScrollbar();
}

function escapeHtml(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

// Search debounce
function handleSearchInput() {
  clearTimeout(searchDebounce);
  currentInventoryPage = 1;
  searchDebounce = setTimeout(loadAssets, 250);
}

// Navigate from Dashboard KPI/status cards directly to filtered Asset Inventory
function openInventoryByStatus(status = 'All') {
  currentFilter = status || 'All';
  currentType = 'All';
  currentOs = 'All';
  currentOsVersion = 'All';
  currentInventoryPage = 1;

  if ($('searchInput')) $('searchInput').value = '';
  if ($('typeFilterSelect')) $('typeFilterSelect').value = 'All';
  if ($('osFilterSelect')) $('osFilterSelect').value = 'All';
  if ($('osVersionFilterSelect')) $('osVersionFilterSelect').value = 'All';

  document.querySelectorAll('.filter-pills .pill-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.status === currentFilter);
  });
  updateSidebarCategoryActiveState();

  const grp = $('navInventoryGroup');
  if (grp) grp.classList.add('open');

  if (currentActiveView !== 'inventory') {
    switchView('inventory');
  } else {
    loadAssets();
  }
}

// Filter pills
function setFilter(status) {
  currentFilter = status;
  currentInventoryPage = 1;
  document.querySelectorAll('.filter-pills .pill-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.status === status);
  });
  loadAssets();
}

function setTypeFilter(type) {
  currentType = type;
  updateSidebarCategoryActiveState();
  loadAssets();
}

function matchesOsFamily(osName, family) {
  if (!family || family === 'All') return true;
  const s = (osName || '').toLowerCase();
  const f = family.toLowerCase();
  if (f === 'ubuntu' || f === 'linux') return s.includes('ubuntu') || s.includes('linux') || s.includes('debian');
  if (f === 'windows') return s.includes('windows');
  if (f === 'macos' || f === 'mac') return s.includes('mac') || s.includes('darwin') || s.includes('apple');
  return s.includes(f);
}

function populateOsVersionDropdown() {
  const sel = $('osVersionFilterSelect');
  if (!sel) return;
  const sourceVersions = allOsVersionsCache.length > 0
    ? allOsVersionsCache
    : [...new Set(allAssetsCache.map(a => (a.os_name || '').trim()).filter(Boolean))];
  const filtered = sourceVersions.filter(v => matchesOsFamily(v, currentOs));
  sel.innerHTML = `<option value="All">All OS Versions</option>` +
    filtered.map(v => `<option value="${escapeHtml(v)}">${escapeHtml(v)}</option>`).join('');
  if (currentOsVersion !== 'All' && filtered.includes(currentOsVersion)) {
    sel.value = currentOsVersion;
  } else {
    currentOsVersion = 'All';
    sel.value = 'All';
  }
}

function setOsFilter(os) {
  currentOs = os;
  currentInventoryPage = 1;
  populateOsVersionDropdown();
  loadAssets();
}

function setOsVersionFilter(ver) {
  currentOsVersion = ver || 'All';
  currentInventoryPage = 1;
  loadAssets();
}

// =============================================================================
// REPORTS VIEW
// =============================================================================

async function renderReportsView() {
  try {
    const statsData = await api('/api/stats');
    const total = statsData.total || 0;

    // 1. Status table
    const statusTbody = $('reportStatusTableBody');
    if (statusTbody) {
      const statuses = [
        { label: 'Available (In Stock)', count: statsData.available || 0, badge: 'available' },
        { label: 'Assigned (In Use)', count: statsData.assigned || 0, badge: 'assigned' },
        { label: 'In Repair', count: statsData.repair || 0, badge: 'repair' },
        { label: 'Retired', count: statsData.retired || 0, badge: 'retired' }
      ];

      statusTbody.innerHTML = '';
      for (const s of statuses) {
        const pct = total > 0 ? Math.round((s.count / total) * 100) : 0;
        const tr = document.createElement('tr');
        tr.innerHTML = `
          <td>
            <span class="badge-status ${s.badge}">
              <span class="dot"></span> ${s.label}
            </span>
          </td>
          <td style="font-weight: 600; font-variant-numeric: tabular-nums;">${s.count}</td>
          <td>
            <div style="display: flex; align-items: center; gap: 8px;">
              <div style="flex: 1; height: 6px; background: var(--border-color); border-radius: 3px; overflow: hidden;">
                <div style="width: ${pct}%; height: 100%; background: var(--primary);"></div>
              </div>
              <span style="font-size: 11.5px; color: var(--text-secondary); width: 34px;">${pct}%</span>
            </div>
          </td>
        `;
        statusTbody.appendChild(tr);
      }
    }

    // 2. Categories breakdown
    const catList = $('reportCategoryList');
    if (catList) {
      const byType = statsData.by_type || {};
      const entries = Object.entries(byType);
      if (entries.length === 0) {
        catList.innerHTML = `<div style="color: var(--text-secondary); font-size: 13px;">No category records yet.</div>`;
      } else {
        catList.innerHTML = entries.map(([type, count]) => {
          const pct = total > 0 ? Math.round((count / total) * 100) : 0;
          return `
            <div style="display: flex; flex-direction: column; gap: 3px;">
              <div style="display: flex; justify-content: space-between; font-size: 12.5px;">
                <span style="font-weight: 500; color: var(--text-main);">${escapeHtml(type)}</span>
                <span style="color: var(--text-secondary); font-variant-numeric: tabular-nums;">${count} units (${pct}%)</span>
              </div>
              <div style="height: 6px; background: var(--border-color); border-radius: 3px; overflow: hidden;">
                <div style="width: ${pct}%; height: 100%; background: var(--primary);"></div>
              </div>
            </div>
          `;
        }).join('');
      }
    }

    // 3. Manufacturers breakdown
    const mfgList = $('reportManufacturerList');
    if (mfgList) {
      const byMfg = statsData.by_manufacturer || {};
      const entries = Object.entries(byMfg);
      if (entries.length === 0) {
        mfgList.innerHTML = `<div style="color: var(--text-secondary); font-size: 13px;">No manufacturer records yet.</div>`;
      } else {
        mfgList.innerHTML = entries.map(([mfg, count]) => {
          const pct = total > 0 ? Math.round((count / total) * 100) : 0;
          return `
            <div style="display: flex; flex-direction: column; gap: 3px;">
              <div style="display: flex; justify-content: space-between; font-size: 12.5px;">
                <span style="font-weight: 500; color: var(--text-main);">${escapeHtml(mfg)}</span>
                <span style="color: var(--text-secondary); font-variant-numeric: tabular-nums;">${count} units (${pct}%)</span>
              </div>
              <div style="height: 6px; background: var(--border-color); border-radius: 3px; overflow: hidden;">
                <div style="width: ${pct}%; height: 100%; background: #059669;"></div>
              </div>
            </div>
          `;
        }).join('');
      }
    }
  } catch (e) {}
}

// Excel Export (.xlsx)
function downloadExcel() {
  toast('Preparing Excel (.xlsx) export...', 'info');
  const q = $('searchInput') ? $('searchInput').value.trim() : '';
  const status = currentFilter;
  const type = currentType;
  const os = currentOs;
  const osVersion = currentOsVersion;
  window.location.href = `/api/export.xlsx?q=${encodeURIComponent(q)}&status=${encodeURIComponent(status)}&type=${encodeURIComponent(type)}&os=${encodeURIComponent(os)}&os_version=${encodeURIComponent(osVersion)}`;
}

// Remote Agent Modal
let currentTargetMode = 'lan';
let customServerBase = '';

function setCustomServerIp(val) {
  const clean = (val || '').trim();
  if (clean) {
    if (clean.startsWith('http://') || clean.startsWith('https://')) {
      customServerBase = clean.replace(/\/+$/, '');
    } else {
      const port = window.location.port || '5000';
      customServerBase = clean.includes(':') ? `http://${clean}` : `http://${clean}:${port}`;
    }
  } else {
    customServerBase = '';
  }
  if ($('currentServerLabel')) $('currentServerLabel').textContent = getServerBaseUrl();
  updateAgentCommandBoxes();
}

function setServerTarget(mode) {
  currentTargetMode = mode;
  customServerBase = '';
  if ($('customServerIpInput')) $('customServerIpInput').value = '';
  if ($('btnModalLan') && $('btnModalLocal')) {
    if (mode === 'lan') {
      $('btnModalLan').className = 'btn btn-sm btn-primary';
      $('btnModalLocal').className = 'btn btn-sm btn-secondary';
    } else {
      $('btnModalLan').className = 'btn btn-sm btn-secondary';
      $('btnModalLocal').className = 'btn btn-sm btn-primary';
    }
  }
  const base = getServerBaseUrl();
  if ($('currentServerLabel')) $('currentServerLabel').textContent = base;
  updateAgentCommandBoxes();
}

function getServerBaseUrl() {
  if (customServerBase) {
    return customServerBase;
  }
  if (currentTargetMode === 'localhost') {
    const port = window.location.port || '5000';
    return `http://127.0.0.1:${port}`;
  }
  if (window.APP_BRANDING && window.APP_BRANDING.public_base_url) {
    return String(window.APP_BRANDING.public_base_url).replace(/\/+$/, '');
  }
  // Check if browser was opened via a domain or explicit LAN IP/host (not 127.0.0.1 and not docker internal 172.x)
  if (window.location.hostname &&
      window.location.hostname !== '127.0.0.1' &&
      window.location.hostname !== 'localhost' &&
      !window.location.hostname.startsWith('172.')) {
    return `${window.location.protocol}//${window.location.host}`;
  }
  if (window.SERVER_LAN_URL && !window.SERVER_LAN_URL.includes('172.') && !window.SERVER_LAN_URL.includes('127.0.0.1')) {
    return window.SERVER_LAN_URL;
  }
  if (window.SERVER_LAN_IP && !window.SERVER_LAN_IP.startsWith('172.') && !window.SERVER_LAN_IP.startsWith('127.')) {
    const port = window.location.port ? `:${window.location.port}` : '';
    return `${window.location.protocol}//${window.SERVER_LAN_IP}${port}`;
  }
  return `${window.location.protocol}//${window.location.host}`;
}

let currentEnrollmentToken = '';
let currentEnrollmentCode = '';

async function fetchAgentEnrollmentToken() {
  if (!isAdminOrAbove()) return '';
  try {
    const res = await api('/api/agent/enrollment-token');
    if (res && res.token) {
      currentEnrollmentToken = res.token;
      currentEnrollmentCode = res.short_code || '';
      updateAgentCommandBoxes();
    }
  } catch (e) {}
  return currentEnrollmentToken;
}

function getLinuxCommand() {
  const origin = getServerBaseUrl();
  if (currentEnrollmentCode) {
    return `curl -sSL ${origin}/sh/${encodeURIComponent(currentEnrollmentCode)} | sudo bash`;
  }
  const q = currentEnrollmentToken ? `?enroll=${encodeURIComponent(currentEnrollmentToken)}` : '';
  return `curl -sSL "${origin}/agent.sh${q}" | sudo bash`;
}

function getWindowsCommand() {
  const origin = getServerBaseUrl();
  if (currentEnrollmentCode) {
    return `irm ${origin}/ps/${encodeURIComponent(currentEnrollmentCode)} | iex`;
  }
  const q = currentEnrollmentToken ? `?enroll=${encodeURIComponent(currentEnrollmentToken)}` : '';
  return `irm "${origin}/agent.ps1${q}" | iex`;
}

function getMacCommand() {
  const origin = getServerBaseUrl();
  if (currentEnrollmentCode) {
    return `curl -sSL ${origin}/sh/${encodeURIComponent(currentEnrollmentCode)} | bash`;
  }
  const q = currentEnrollmentToken ? `?enroll=${encodeURIComponent(currentEnrollmentToken)}` : '';
  return `curl -sSL "${origin}/agent.sh${q}" | bash`;
}

function updateAgentCommandBoxes() {
  const lCmd = getLinuxCommand();
  const wCmd = getWindowsCommand();
  const mCmd = getMacCommand();
  if ($('agentCommandLinux')) $('agentCommandLinux').textContent = lCmd;
  if ($('agentCommandWindows')) $('agentCommandWindows').textContent = wCmd;
  if ($('agentCommandMac')) $('agentCommandMac').textContent = mCmd;
  if ($('settingsAgentCommandLinux')) $('settingsAgentCommandLinux').textContent = lCmd;
  if ($('settingsAgentCommandWindows')) $('settingsAgentCommandWindows').textContent = wCmd;
  if ($('settingsAgentCommandMac')) $('settingsAgentCommandMac').textContent = mCmd;
}

async function refreshDynamicNetworkIp() {
  try {
    const browserOrigin = (window.location && window.location.origin && !window.location.hostname.startsWith('127.') && window.location.hostname !== 'localhost' && !window.location.hostname.startsWith('172.'))
      ? `?origin=${encodeURIComponent(window.location.origin)}`
      : '';
    const data = await api(`/api/network-ip${browserOrigin}`);
    if (data && data.ip && !data.ip.startsWith('172.') && !data.ip.startsWith('127.')) {
      window.SERVER_LAN_IP = data.ip;
      window.SERVER_LAN_URL = data.url;
      if ($('modalLanIpLabel')) $('modalLanIpLabel').textContent = data.ip;
      if ($('btnModalLan')) $('btnModalLan').textContent = data.is_domain ? `Domain (${data.ip})` : `LAN IP (${data.ip})`;
      if ($('currentServerLabel')) $('currentServerLabel').textContent = getServerBaseUrl();
      updateAgentCommandBoxes();
    }
  } catch (e) {}
}

function openAgentModal() {
  if ($('currentServerLabel')) $('currentServerLabel').textContent = getServerBaseUrl();
  updateAgentCommandBoxes();
  $('agentModal').classList.add('active');
  fetchAgentEnrollmentToken();
  refreshDynamicNetworkIp();
}

function closeAgentModal() {
  $('agentModal').classList.remove('active');
}

function copyMacCommand() {
  navigator.clipboard.writeText(getMacCommand()).then(() => {
    toast('macOS agent command copied! Run in Terminal on your Mac.', 'success');
  }).catch(() => {
    toast('Select text and copy with Cmd+C', 'info');
  });
}

function copyLinuxCommand() {
  navigator.clipboard.writeText(getLinuxCommand()).then(() => {
    toast('Linux agent command copied! Run with sudo on Ubuntu/Linux.', 'success');
  }).catch(() => {
    toast('Select text and copy with Ctrl+C', 'info');
  });
}

function copyWindowsCommand() {
  navigator.clipboard.writeText(getWindowsCommand()).then(() => {
    toast('Windows agent command copied! Run in PowerShell on Windows.', 'success');
  }).catch(() => {
    toast('Select text and copy with Ctrl+C', 'info');
  });
}

function copyAgentCommand() {
  copyLinuxCommand();
}

// =============================================================================
// APPLICATION INITIALIZATION
// =============================================================================

window.addEventListener('DOMContentLoaded', () => {
  applyRoleBasedUI();

  // Update Remote Command URLs with dynamic origin
  updateAgentCommandBoxes();

  const initialHash = (window.location.hash || '').replace('#', '').trim();
  const targetView = (initialHash && VIEW_TITLES[initialHash]) ? initialHash : 'dashboard';

  if (targetView !== 'inventory') {
    loadAssets();
  }
  if (targetView !== 'dashboard') {
    loadStats();
    loadRecentAssets();
    if (isAdminOrAbove()) loadConfigAlerts();
  }
  if (isAdminOrAbove()) {
    if (targetView !== 'employees') loadEmployees();
    populateCameras();
    if (targetView !== 'settings') refreshDynamicNetworkIp();
  }
  if (typeof itamProInit === 'function') itamProInit();
  if (typeof initInventoryStickyScrollbar === 'function') initInventoryStickyScrollbar();

  // Route according to initial hash or default to target view (loads view-specific data once)
  switchView(targetView);

  // Hash navigation listener
  window.addEventListener('hashchange', () => {
    const hash = (window.location.hash || '').replace('#', '').trim();
    if (hash && VIEW_TITLES[hash] && hash !== currentActiveView) {
      switchView(hash);
    }
  });

  if ($('serial_number')) {
    $('serial_number').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        lookupBarcode();
      }
    });
  }

  if ($('quickBarcodeInput')) {
    $('quickBarcodeInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        if ($('serial_number')) $('serial_number').value = e.target.value;
        lookupBarcode();
      }
    });
  }

  if ($('assetForm')) {
    $('assetForm').addEventListener('submit', saveAsset);
    applyCategoryFieldSchema(($('asset_type') && $('asset_type').value) || 'Laptop', false);
  }

  // Drag-and-drop support for Purchase Bill Upload Box
  const dropZone = $('billDropZone');
  if (dropZone) {
    ['dragenter', 'dragover'].forEach(evt => {
      dropZone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropZone.classList.add('drag-over');
      });
    });
    ['dragleave', 'drop'].forEach(evt => {
      dropZone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropZone.classList.remove('drag-over');
      });
    });
    dropZone.addEventListener('drop', (e) => {
      const file = e.dataTransfer && e.dataTransfer.files ? e.dataTransfer.files[0] : null;
      if (file) analyzeAndAttachBill(file);
    });
  }

  // Drag and drop for image upload
  const dropzone = $('fileDropzone');
  if (dropzone) {
    dropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropzone.style.borderColor = 'var(--primary)';
      dropzone.style.background = 'var(--primary-subtle)';
    });
    dropzone.addEventListener('dragleave', (e) => {
      e.preventDefault();
      dropzone.style.borderColor = '';
      dropzone.style.background = '';
    });
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropzone.style.borderColor = '';
      dropzone.style.background = '';
      const files = e.dataTransfer && e.dataTransfer.files;
      if (files && files.length > 0) {
        processImageScan(files[0], null);
      }
    });
  }
});

// =============================================================================
// AUDIT TRAIL & ACTIVITY LOGS IMPLEMENTATION
// =============================================================================

let currentLogAction = 'All';
let currentLogViewMode = 'devices';
let logSearchDebounce = null;
let currentHistoryAsset = null;
let currentHistoryLogs = [];
let currentTimelineSortOrder = 'desc';

function formatLogTimestamp(ts, includeSeconds = false) {
  if (!ts) return '—';
  try {
    const d = new Date(ts);
    if (!isNaN(d.getTime())) {
      const opts = {
        year: 'numeric', month: 'short', day: 'numeric',
        hour: '2-digit', minute: '2-digit'
      };
      if (includeSeconds) opts.second = '2-digit';
      return d.toLocaleString('en-US', opts);
    }
  } catch (e) {}
  return ts;
}

function setLogViewMode(mode) {
  currentLogViewMode = mode === 'all' ? 'all' : 'devices';
  if ($('btnLogModeDevices')) $('btnLogModeDevices').classList.toggle('active', currentLogViewMode === 'devices');
  if ($('btnLogModeAll')) $('btnLogModeAll').classList.toggle('active', currentLogViewMode === 'all');
  loadAuditLogs();
}

function toggleDiffExpand(btn) {
  const wrap = btn && btn.closest('.diff-container');
  if (!wrap) return;
  const extra = wrap.querySelector('.diff-extra-rows');
  if (!extra) return;
  const isOpen = extra.style.display !== 'none';
  extra.style.display = isOpen ? 'none' : 'flex';
  btn.textContent = isOpen ? btn.dataset.showLabel : 'Hide details';
}

function renderConciseDiffHtml(changes, maxInline = 3) {
  if (!Array.isArray(changes) || changes.length === 0) return '';
  const visible = changes.slice(0, maxInline);
  const hidden = changes.slice(maxInline);
  const renderRow = (ch) => `
    <div class="diff-row">
      <span class="diff-field-name">${escapeHtml(ch.label || ch.field)}:</span>
      <span class="diff-old-val">${escapeHtml(ch.old || 'empty')}</span>
      <span class="diff-arrow-icon">&rarr;</span>
      <span class="diff-new-val">${escapeHtml(ch.new || 'empty')}</span>
    </div>
  `;
  let html = `<div class="diff-container">${visible.map(renderRow).join('')}`;
  if (hidden.length > 0) {
    const label = `+${hidden.length} more field(s) updated`;
    html += `
      <div class="diff-extra-rows" style="display: none; flex-direction: column; gap: 6px;">${hidden.map(renderRow).join('')}</div>
      <button type="button" class="btn-mini-action primary" style="align-self: flex-start; margin-top: 2px;" data-show-label="${escapeHtml(label)}" onclick="toggleDiffExpand(this)">${escapeHtml(label)}</button>
    `;
  }
  html += `</div>`;
  return html;
}

function buildLogDetailsHtml(log, compactMode = false) {
  const actionType = log.action_type || 'MODIFIED';
  if (!log.parsed_details || typeof log.parsed_details !== 'object') return '';
  const p = log.parsed_details;

  if (actionType === 'DELETED' || p.snapshot) {
    const snap = p.snapshot || {};
    return `
      <div style="font-size: 12px; color: #991B1B; margin-top: 4px; padding: 5px 8px; background: rgba(239,68,68,0.06); border-radius: 4px; border: 1px dashed rgba(239,68,68,0.25);">
        <div><strong>Catalog Removal:</strong> Device removed from active inventory.</div>
        ${snap.serial_number ? `<div style="margin-top: 2px;">Serial: <code>${escapeHtml(snap.serial_number)}</code> &bull; Model: ${escapeHtml(snap.manufacturer || '')} ${escapeHtml(snap.model || '')}</div>` : ''}
        ${snap.assigned_to ? `<div>Last Assigned To: <strong>${escapeHtml(snap.assigned_to)}</strong>${snap.department ? ` (${escapeHtml(snap.department)})` : ''}</div>` : ''}
      </div>
    `;
  }
  if (actionType === 'REASSIGNED' || (p.assigned_to && p.previous_assigned_to)) {
    return `
      <div style="font-size: 12.5px; color: #4338CA; margin-top: 3px;">
        Reassigned from <strong>${escapeHtml(p.previous_assigned_to)}</strong> &rarr; to <strong>${escapeHtml(p.assigned_to)}</strong>${p.department ? ` (${escapeHtml(p.department)})` : ''}${p.assigned_date ? ` &bull; Date: <strong>${escapeHtml(p.assigned_date)}</strong>` : ''}
      </div>
    `;
  }
  if (p.changes && Array.isArray(p.changes)) {
    if (compactMode && p.changes.length > 2) {
      return `<div style="font-size: 12px; color: var(--text-secondary); margin-top: 2px;">Updated: ${p.changes.slice(0, 3).map(c => escapeHtml(c.label || c.field)).join(', ')}${p.changes.length > 3 ? ` (+${p.changes.length - 3} more)` : ''}</div>`;
    }
    return renderConciseDiffHtml(p.changes, 3);
  }
  if (p.reason || p.deprecated_at) {
    return `
      <div style="font-size: 12.5px; color: #991B1B; margin-top: 4px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap;">
        <span><strong>Reason:</strong> ${escapeHtml(p.reason || 'Deprecated')}</span>
        ${p.deprecated_at ? `&bull; <span><strong>Date:</strong> ${escapeHtml(p.deprecated_at)}</span>` : ''}
      </div>
      ${p.notes ? `<div style="font-size: 12px; color: var(--text-secondary); margin-top: 2px;"><em>${escapeHtml(p.notes)}</em></div>` : ''}
    `;
  }
  if (p.assigned_to) {
    return `
      <div style="font-size: 12.5px; color: var(--primary); margin-top: 3px;">
        Assigned to <strong>${escapeHtml(p.assigned_to)}</strong>${p.department ? ` (${escapeHtml(p.department)})` : ''}${p.assigned_date ? ` &bull; Date: <strong>${escapeHtml(p.assigned_date)}</strong>` : ''}
      </div>
    `;
  }
  if (p.previous_assigned_to) {
    return `
      <div style="font-size: 12.5px; color: var(--text-secondary); margin-top: 3px;">
        Deassigned from <strong>${escapeHtml(p.previous_assigned_to)}</strong>${p.new_status ? ` &rarr; ${escapeHtml(p.new_status)}` : ''}
      </div>
    `;
  }
  if (p.from && p.to) {
    return `
      <div style="font-size: 12px; margin-top: 3px;">
        Status transition: <span class="diff-old-val">${escapeHtml(p.from)}</span> &rarr; <span class="diff-new-val">${escapeHtml(p.to)}</span>
      </div>
    `;
  }
  if (p.specs && typeof p.specs === 'object') {
    const specEntries = Object.entries(p.specs).filter(([_, v]) => Boolean(v));
    if (specEntries.length > 0) {
      return `
        <div style="font-size: 12px; color: var(--text-secondary); margin-top: 3px;">
          ${specEntries.map(([k, v]) => `<strong>${escapeHtml(k.toUpperCase())}:</strong> ${escapeHtml(v)}`).join(' &bull; ')}
        </div>
      `;
    }
  }
  return '';
}

async function loadAuditLogs() {
  const tbody = $('logsTableBody');
  const thead = $('logsTableHead');
  if (!tbody) return;

  const q = ($('logSearchInput') ? $('logSearchInput').value.trim() : '');
  const action = currentLogAction || 'All';

  if (currentLogViewMode === 'devices') {
    if (thead) {
      thead.innerHTML = `
        <tr>
          <th style="width: 210px;">Device / Serial Tag</th>
          <th style="width: 170px;">Status &amp; Assignee</th>
          <th>Latest Activity</th>
          <th style="width: 165px;">Last Updated</th>
          <th style="width: 85px; text-align: center;">Events</th>
          <th style="width: 145px; text-align: right; padding-right: 12px;">Action</th>
        </tr>
      `;
    }

    try {
      const data = await api(`/api/logs/devices?q=${encodeURIComponent(q)}&action=${encodeURIComponent(action)}`);
      tbody.innerHTML = '';
      const devices = data.devices || [];

      if ($('logsCount')) {
        $('logsCount').textContent = `${devices.length} device(s) • ${data.total_events || 0} total events`;
      }

      if (devices.length === 0) {
        tbody.innerHTML = `
          <tr>
            <td colspan="6" style="text-align: center; padding: 40px; color: var(--text-secondary);">
              No device activity records found matching your filter criteria.
            </td>
          </tr>
        `;
        return;
      }

      for (const dev of devices) {
        const tr = document.createElement('tr');
        const latestAction = dev.latest_action || 'MODIFIED';
        const actionClass = latestAction.toLowerCase();
        const formattedTime = formatLogTimestamp(dev.latest_timestamp, false);

        const st = (dev.asset_status || 'Available').toLowerCase();
        let statusClass = 'available';
        if (st.includes('assigned')) statusClass = 'assigned';
        else if (st.includes('repair')) statusClass = 'repair';
        else if (st.includes('retired') || st.includes('deprecated') || st.includes('removed')) statusClass = 'deprecated';

        tr.innerHTML = `
          <td>
            <div style="font-weight: 600; font-size: 12.5px; color: var(--text-main); font-family: var(--font-mono);">${escapeHtml(dev.asset_serial || dev.asset_barcode || '—')}</div>
            <div style="font-size: 12px; color: var(--text-secondary);">${escapeHtml(dev.device_name || dev.model_label || 'Device')}</div>
          </td>
          <td>
            <span class="badge-status ${statusClass}"><span class="dot"></span> ${escapeHtml(dev.asset_status || 'Available')}</span>
            ${dev.assigned_to ? `<div style="font-size: 11.5px; color: var(--text-secondary); margin-top: 3px;">${escapeHtml(dev.assigned_to)}</div>` : ''}
          </td>
          <td>
            <div style="display: flex; align-items: center; gap: 7px; flex-wrap: wrap;">
              <span class="action-badge ${actionClass}">${escapeHtml(latestAction.replace('_', ' '))}</span>
              <span style="font-weight: 600; font-size: 13px; color: var(--text-main);">${escapeHtml(dev.latest_title || 'Event Logged')}</span>
            </div>
            <div style="font-size: 11.5px; color: var(--text-secondary); margin-top: 2px;">by ${escapeHtml(dev.latest_changed_by || 'Admin')}</div>
          </td>
          <td style="font-size: 12px; color: var(--text-main); white-space: nowrap;">${escapeHtml(formattedTime)}</td>
          <td style="text-align: center;">
            <span class="code-badge" style="font-weight: 600;">${dev.total_events}</span>
          </td>
          <td style="text-align: right; white-space: nowrap;">
            <button type="button" class="btn btn-primary btn-sm" data-asset-id="${dev.asset_id || ''}" data-serial="${escapeHtml(dev.asset_serial || '')}" data-barcode="${escapeHtml(dev.asset_barcode || '')}" onclick="openDeviceActivityByRef(this.dataset.assetId ? Number(this.dataset.assetId) : null, this.dataset.serial, this.dataset.barcode)">
              <span>View Activity</span>
            </button>
          </td>
        `;
        tbody.appendChild(tr);
      }
    } catch (err) {
      tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:30px; color:#DC2626;">Failed to load device activity: ${escapeHtml(err.message)}</td></tr>`;
    }
    return;
  }

  // 'all' events view
  if (thead) {
    thead.innerHTML = `
      <tr>
        <th style="width: 160px;">Timestamp</th>
        <th style="width: 130px; text-align: center;">Action</th>
        <th style="width: 190px;">Device / Tag</th>
        <th>Activity &amp; Modification Details</th>
        <th style="width: 120px; text-align: right; padding-right: 14px;">Changed By</th>
        <th style="width: 60px; text-align: center;">Action</th>
      </tr>
    `;
  }

  const url = `/api/logs?q=${encodeURIComponent(q)}&action=${encodeURIComponent(action)}&limit=100`;

  try {
    const data = await api(url);
    tbody.innerHTML = '';
    const logs = data.logs || [];

    if ($('logsCount')) {
      $('logsCount').textContent = `Showing ${logs.length} of ${data.total || 0} events`;
    }

    if (logs.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6" style="text-align: center; padding: 40px; color: var(--text-secondary);">
            No audit records found matching your filter criteria.
          </td>
        </tr>
      `;
      return;
    }

    const logsFrag = document.createDocumentFragment();
    for (const log of logs) {
      const tr = document.createElement('tr');
      const actionType = log.action_type || 'MODIFIED';
      const actionClass = actionType.toLowerCase();
      const formattedTime = formatLogTimestamp(log.timestamp, true);
      const detailsHtml = buildLogDetailsHtml(log, true);

      tr.innerHTML = `
        <td style="font-size: 12px; color: var(--text-secondary); white-space: nowrap;">
          <div style="font-weight: 500; color: var(--text-main);">${escapeHtml(formattedTime)}</div>
        </td>
        <td style="text-align: center;">
          <span class="action-badge ${actionClass}">${escapeHtml(actionType.replace('_', ' '))}</span>
        </td>
        <td>
          <div style="font-weight: 600; font-size: 12.5px; color: var(--text-main); font-family: var(--font-mono);">${escapeHtml(log.asset_serial || log.asset_barcode || '—')}</div>
          ${log.device_name ? `<div style="font-size: 11.5px; color: var(--text-secondary);">${escapeHtml(log.device_name)}</div>` : ''}
          <button type="button" class="btn btn-sm" style="padding: 1px 7px; font-size: 10.5px; margin-top: 4px; background: rgba(37,99,235,0.08); color: var(--primary); border: 1px solid rgba(37,99,235,0.2); font-weight: 500;" data-asset-id="${log.asset_id || ''}" data-serial="${escapeHtml(log.asset_serial || '')}" data-barcode="${escapeHtml(log.asset_barcode || '')}" onclick="openDeviceActivityByRef(this.dataset.assetId ? Number(this.dataset.assetId) : null, this.dataset.serial, this.dataset.barcode)">View Activity</button>
        </td>
        <td>
          <div style="font-weight: 600; font-size: 13px; color: var(--text-main);">${escapeHtml(log.title || 'Event Logged')}</div>
          ${detailsHtml}
        </td>
        <td style="text-align: right; font-size: 12px; color: var(--text-secondary); padding-right: 14px; white-space: nowrap;">
          <span style="display: inline-block; padding: 2px 7px; background: var(--bg-surface-hover); border-radius: var(--radius-sm); border: 1px solid var(--border-color); font-weight: 500;">
            ${escapeHtml(log.changed_by || 'Admin')}
          </span>
        </td>
        <td style="text-align: center; white-space: nowrap;">
          ${isSuperAdmin() ? `
            <button type="button" class="action-log-del" onclick="deleteSingleLogEntry(${log.id}, event)" title="Delete this audit record">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width: 13px; height: 13px;"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
            </button>
          ` : '<span style="font-size: 11px; color: var(--text-muted);">—</span>'}
        </td>
      `;
      logsFrag.appendChild(tr);
    }
    tbody.appendChild(logsFrag);
  } catch (err) {
    tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding:30px; color:#DC2626;">Failed to load logs: ${escapeHtml(err.message)}</td></tr>`;
  }
}

function handleLogSearchInput() {
  clearTimeout(logSearchDebounce);
  logSearchDebounce = setTimeout(loadAuditLogs, 250);
}

function setLogActionFilter(action) {
  currentLogAction = action;
  loadAuditLogs();
}

function downloadLogsExcel() {
  const q = ($('logSearchInput') ? $('logSearchInput').value.trim() : '');
  const action = currentLogAction || 'All';
  window.location.href = `/api/export-logs.xlsx?q=${encodeURIComponent(q)}&action=${encodeURIComponent(action)}`;
}

// =============================================================================
// DEVICE LIFECYCLE TIMELINE MODAL
// =============================================================================

function setTimelineSortOrder(order) {
  currentTimelineSortOrder = order === 'asc' ? 'asc' : 'desc';
  if ($('btnTimelineNewest')) $('btnTimelineNewest').classList.toggle('active', currentTimelineSortOrder === 'desc');
  if ($('btnTimelineOldest')) $('btnTimelineOldest').classList.toggle('active', currentTimelineSortOrder === 'asc');
  renderTimelineItems(currentHistoryLogs);
}

function renderTimelineItems(logs) {
  const timelineEl = $('historyTimeline');
  if (!timelineEl) return;

  if ($('historyEventCountLabel')) {
    $('historyEventCountLabel').textContent = `${logs.length} Activity Record${logs.length === 1 ? '' : 's'} (Ordered by Date & Time)`;
  }

  if (!logs || logs.length === 0) {
    timelineEl.innerHTML = `
      <div style="text-align: center; padding: 35px 20px; color: var(--text-secondary);">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" style="width: 36px; height: 36px; margin-bottom: 8px; opacity: 0.5;"><circle cx="12" cy="12" r="10"></circle><polyline points="12 6 12 12 16 14"></polyline></svg>
        <div>No historical change logs recorded yet for this device.</div>
      </div>
    `;
    return;
  }

  const ordered = currentTimelineSortOrder === 'asc' ? [...logs].reverse() : [...logs];
  const assetIdForDelete = currentHistoryAsset && currentHistoryAsset.id ? currentHistoryAsset.id : null;
  timelineEl.innerHTML = '';

  for (const log of ordered) {
    const item = document.createElement('div');
    const actionType = log.action_type || 'MODIFIED';
    const actionClass = actionType.toLowerCase();
    item.className = `timeline-item ${actionClass}`;

    const formattedTime = formatLogTimestamp(log.timestamp, false);

    let iconSvg = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/></svg>`;
    if (actionType === 'ASSIGNED') {
      iconSvg = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>`;
    } else if (actionType === 'REASSIGNED') {
      iconSvg = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="17 1 21 5 17 9"/><path d="M3 11V9a4 4 0 0 1 4-4h14"/><polyline points="7 23 3 19 7 15"/><path d="M21 13v2a4 4 0 0 1-4 4H3"/></svg>`;
    } else if (actionType === 'UNASSIGNED') {
      iconSvg = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="18" y1="8" x2="23" y2="13"/><line x1="23" y1="8" x2="18" y2="13"/></svg>`;
    } else if (actionType === 'DEPRECATED') {
      iconSvg = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>`;
    } else if (actionType === 'REGISTERED') {
      iconSvg = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`;
    } else if (actionType === 'MODIFIED') {
      iconSvg = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"/><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"/></svg>`;
    } else if (actionType === 'DELETED') {
      iconSvg = `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>`;
    }

    const detailsHtml = buildLogDetailsHtml(log, false);

    item.innerHTML = `
      <div class="timeline-bullet">${iconSvg}</div>
      <div class="timeline-card">
        <div class="timeline-header">
          <div class="timeline-title">
            <span class="action-badge ${actionClass}">${escapeHtml(actionType.replace('_', ' '))}</span>
            <span>${escapeHtml(log.title || 'Event')}</span>
          </div>
          <div style="display: flex; align-items: center; gap: 8px;">
            <div class="timeline-meta">
              <span>${escapeHtml(formattedTime)}</span>
              &bull;
              <span>by ${escapeHtml(log.changed_by || 'Admin')}</span>
            </div>
            ${(assetIdForDelete && isSuperAdmin()) ? `
              <button type="button" class="timeline-del-btn" onclick="deleteSingleLogFromHistory(${log.id}, ${assetIdForDelete}, event)" title="Delete this history entry">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width: 12px; height: 12px;"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
              </button>
            ` : ''}
          </div>
        </div>
        ${detailsHtml}
      </div>
    `;
    timelineEl.appendChild(item);
  }
}

async function openDeviceActivityByRef(assetId, serial = '', barcode = '') {
  if (assetId && Number(assetId) > 0) {
    return openDeviceHistoryModal(Number(assetId));
  }
  return openDeviceHistoryModal(null, serial, barcode);
}

async function openDeviceHistoryModal(assetId, serial = '', barcode = '') {
  const modal = $('deviceHistoryModal');
  if (!modal) return;
  modal.classList.add('active');

  const titleEl = $('historyDeviceTitle');
  const subtitleEl = $('historyDeviceSubtitle');
  const badgeEl = $('historyDeviceStatusBadge');
  const timelineEl = $('historyTimeline');
  const bannerEl = $('historyDeprecationBanner');
  const finEl = $('historyFinancialSummary');

  const refLabel = assetId ? `#${assetId}` : (serial || barcode || 'Device');
  if (titleEl) titleEl.textContent = `Loading ${refLabel}...`;
  if (timelineEl) timelineEl.innerHTML = `<div style="text-align:center; padding:30px; color:var(--text-secondary);">Retrieving lifecycle audit trail...</div>`;
  if (bannerEl) bannerEl.style.display = 'none';
  if (finEl) finEl.style.display = 'none';

  try {
    const endpoint = assetId
      ? `/api/assets/${assetId}/logs`
      : `/api/logs/device?serial=${encodeURIComponent(serial || '')}&barcode=${encodeURIComponent(barcode || '')}`;
    const data = await api(endpoint);
    const asset = data.asset;
    const logs = data.logs || [];
    currentHistoryAsset = asset;
    currentHistoryLogs = logs;

    if (asset) {
      const devName = asset.device_name || `${asset.manufacturer || ''} ${asset.model || ''}`.trim() || `Asset #${asset.id}`;
      if (titleEl) titleEl.textContent = devName;
      if (subtitleEl) subtitleEl.textContent = `Serial / Service Tag: ${asset.serial_number || asset.barcode} • Category: ${asset.asset_type || 'Device'} • Assigned: ${asset.assigned_to || 'Unassigned'}`;

      const st = (asset.status || 'Available').toLowerCase();
      let badgeClass = 'available';
      if (st.includes('assigned')) badgeClass = 'assigned';
      else if (st.includes('repair')) badgeClass = 'repair';
      else if (st.includes('retired') || st.includes('deprecated')) badgeClass = 'deprecated';

      if (badgeEl) {
        badgeEl.className = `badge-status ${badgeClass}`;
        badgeEl.innerHTML = `<span class="dot"></span> ${escapeHtml(asset.status || 'Available')}`;
      }

      if (st.includes('deprecated') || st.includes('retired')) {
        if (bannerEl) bannerEl.style.display = 'flex';
        if ($('historyDeprecationHeader')) {
          $('historyDeprecationHeader').textContent = `Device is ${asset.status}`;
        }
        if ($('historyDeprecationDetails')) {
          $('historyDeprecationDetails').innerHTML = `
            ${asset.deprecated_at ? `<strong>Deprecation Date:</strong> ${escapeHtml(asset.deprecated_at)} &bull; ` : ''}
            <strong>Reason:</strong> ${escapeHtml(asset.deprecation_reason || asset.notes || 'End of lifecycle')}
          `;
        }
      }

      if ($('btnHistoryDeprecateDirect')) {
        $('btnHistoryDeprecateDirect').style.display = isAdminOrAbove() ? 'inline-flex' : 'none';
      }
      if ($('btnDeleteDeviceHistory')) {
        $('btnDeleteDeviceHistory').style.display = isSuperAdmin() ? 'inline-flex' : 'none';
      }

      if (finEl && (asset.purchase_price !== null && asset.purchase_price !== undefined || asset.vendor_name || asset.purchase_date || asset.warranty_expiry || asset.has_bill)) {
        const cur = asset.currency || 'INR';
        const priceTxt = asset.purchase_price !== null && asset.purchase_price !== undefined ? formatMoney(asset.purchase_price, cur) : '—';
        const depTxt = asset.depreciated_value !== null && asset.depreciated_value !== undefined ? `${formatMoney(asset.depreciated_value, cur)} (-${asset.depreciation_percent || 0}%)` : '—';
        const warHtml = asset.warranty_expiry ? `${escapeHtml(asset.warranty_expiry)} ${getWarrantyBadgeHtml(asset.warranty_status, asset.warranty_expiry, asset.warranty_days_remaining)}` : '—';
        const billBtn = (asset.has_bill || asset.bill_details || asset.vendor_name || asset.invoice_number || asset.purchase_price !== null)
          ? `<button type="button" class="btn btn-secondary btn-sm" style="margin-top:4px;" onclick="openAssetBillDetailsModal(${Number(asset.id)})">${asset.has_bill ? 'View More &amp; Attached Bill' : 'View Purchase Details'}</button>`
          : '';
        finEl.innerHTML = `
          <div><div style="font-size:10.5px; color:var(--text-secondary); font-weight:600; text-transform:uppercase;">Vendor &amp; Date</div><div style="font-weight:600;">${escapeHtml(asset.vendor_name || '—')}</div><div style="font-size:11px; color:var(--text-secondary);">${escapeHtml(asset.purchase_date || '')}${asset.invoice_number ? ' • #' + escapeHtml(asset.invoice_number) : ''}</div></div>
          <div><div style="font-size:10.5px; color:var(--text-secondary); font-weight:600; text-transform:uppercase;">Purchase Price</div><div style="font-weight:700;">${priceTxt}</div></div>
          <div><div style="font-size:10.5px; color:var(--text-secondary); font-weight:600; text-transform:uppercase;">Depreciated Value</div><div style="font-weight:700; color:var(--primary);">${depTxt}</div></div>
          <div><div style="font-size:10.5px; color:var(--text-secondary); font-weight:600; text-transform:uppercase;">Warranty &amp; Bill</div><div>${warHtml}</div>${billBtn}</div>
        `;
        finEl.style.display = 'grid';
      }
    } else if (logs.length > 0) {
      const firstLog = logs[0];
      const devName = firstLog.device_name || `Archived Device ${refLabel}`;
      if (titleEl) titleEl.textContent = `${devName} (Removed)`;
      if (subtitleEl) subtitleEl.textContent = `Serial / Tag: ${firstLog.asset_serial || firstLog.asset_barcode || '—'} • Status: Removed / Deleted from catalog`;
      if (badgeEl) {
        badgeEl.className = 'badge-status deprecated';
        badgeEl.innerHTML = `<span class="dot" style="background:#EF4444;"></span> Removed / Archived`;
      }
      currentHistoryAsset = {
        id: firstLog.asset_id || assetId,
        isDeleted: true,
        serial_number: firstLog.asset_serial,
        barcode: firstLog.asset_barcode,
        device_name: firstLog.device_name
      };
      if ($('btnHistoryDeprecateDirect')) {
        $('btnHistoryDeprecateDirect').style.display = 'none';
      }
      if ($('btnDeleteDeviceHistory')) {
        $('btnDeleteDeviceHistory').style.display = isSuperAdmin() ? 'inline-flex' : 'none';
      }
    } else {
      if (titleEl) titleEl.textContent = `Device ${refLabel}`;
      if (subtitleEl) subtitleEl.textContent = 'Device not found in catalog';
      if ($('btnHistoryDeprecateDirect')) {
        $('btnHistoryDeprecateDirect').style.display = 'none';
      }
      if ($('btnDeleteDeviceHistory')) {
        $('btnDeleteDeviceHistory').style.display = 'none';
      }
    }

    renderTimelineItems(logs);
  } catch (err) {
    if (timelineEl) timelineEl.innerHTML = `<div style="text-align:center; padding:30px; color:#DC2626;">Failed to load device history: ${escapeHtml(err.message)}</div>`;
  }
}

// Clear / Delete Device History
async function confirmDeleteCurrentDeviceHistory() {
  if (!currentHistoryAsset || !currentHistoryAsset.id) {
    toast('No asset selected', 'error');
    return;
  }
  const asset = currentHistoryAsset;
  const assetId = asset.id;
  const devLabel = asset.device_name || asset.serial_number || `Asset #${assetId}`;

  if (!confirm(`Are you sure you want to permanently delete all history records for this device (${devLabel})?\n\nThis will remove all change logs, assignment records, and audit events for this device. This action cannot be undone.`)) {
    return;
  }

  try {
    const res = await api(`/api/assets/${assetId}/logs`, { method: 'DELETE' });
    toast(res.message || 'Device history cleared successfully', 'info');
    // Refresh modal timeline
    await openDeviceHistoryModal(assetId);
    // Refresh audit logs table if active
    if (typeof loadAuditLogs === 'function') {
      loadAuditLogs();
    }
  } catch (err) {
    toast('Failed to clear device history: ' + err.message, 'error');
  }
}

// Delete Single Log Entry from Device History Modal
async function deleteSingleLogFromHistory(logId, assetId, e) {
  if (e && e.stopPropagation) e.stopPropagation();
  if (!confirm('Are you sure you want to permanently delete this history event?')) {
    return;
  }
  try {
    await api(`/api/logs/${logId}`, { method: 'DELETE' });
    toast('History entry deleted', 'info');
    await openDeviceHistoryModal(assetId);
    if (typeof loadAuditLogs === 'function') {
      loadAuditLogs();
    }
  } catch (err) {
    toast('Failed to delete history entry: ' + err.message, 'error');
  }
}

// Delete Single Log Entry from Audit Trail Table
async function deleteSingleLogEntry(logId, e) {
  if (e && e.stopPropagation) e.stopPropagation();
  if (!confirm(`Are you sure you want to delete audit log #${logId}?`)) {
    return;
  }
  try {
    await api(`/api/logs/${logId}`, { method: 'DELETE' });
    toast(`Log #${logId} deleted`, 'info');
    loadAuditLogs();
  } catch (err) {
    toast('Failed to delete log: ' + err.message, 'error');
  }
}

// Clear All Audit Logs
async function confirmClearAllLogs() {
  if (!confirm('WARNING: Are you sure you want to permanently delete ALL activity logs and audit history in the entire system?\n\nThis action cannot be undone.')) {
    return;
  }
  try {
    const res = await api('/api/logs', { method: 'DELETE' });
    toast(res.message || 'All audit logs cleared successfully', 'info');
    loadAuditLogs();
  } catch (err) {
    toast('Failed to clear audit logs: ' + err.message, 'error');
  }
}

function closeDeviceHistoryModal() {
  const modal = $('deviceHistoryModal');
  if (modal) modal.classList.remove('active');
  currentHistoryAsset = null;
}

function triggerDeprecateFromHistory() {
  if (currentHistoryAsset) {
    const asset = currentHistoryAsset;
    closeDeviceHistoryModal();
    openDeprecateModal(
      asset.id,
      asset.serial_number || asset.barcode,
      `${asset.manufacturer || ''} ${asset.model || ''}`.trim()
    );
  }
}

// =============================================================================
// DEDICATED DEPRECATE DEVICE MODAL
// =============================================================================

function openDeprecateModal(assetId, serial, model) {
  const modal = $('deprecateModal');
  if (!modal) return;
  $('deprecateAssetId').value = assetId;
  $('deprecateAssetLabel').textContent = `#${assetId} — ${serial || 'N/A'}${model ? ` (${model})` : ''}`;

  // Default date to today (YYYY-MM-DD)
  const today = new Date().toISOString().split('T')[0];
  $('deprecateDateInput').value = today;
  $('deprecateReasonSelect').value = 'Obsolete / End of Life';
  $('groupDeprecateCustomReason').style.display = 'none';
  $('deprecateCustomReason').value = '';
  $('deprecateNotesInput').value = '';

  modal.classList.add('active');
}

function closeDeprecateModal() {
  const modal = $('deprecateModal');
  if (modal) modal.classList.remove('active');
}

function handleDeprecateReasonChange(val) {
  const customGroup = $('groupDeprecateCustomReason');
  if (customGroup) {
    customGroup.style.display = val === 'Other' ? 'block' : 'none';
  }
}

async function submitDeprecateAsset() {
  const assetId = $('deprecateAssetId').value;
  if (!assetId) return;

  const selectVal = $('deprecateReasonSelect').value;
  let reason = selectVal;
  if (selectVal === 'Other') {
    reason = $('deprecateCustomReason').value.trim() || 'Other / Custom reason';
  }

  const depDate = $('deprecateDateInput').value.trim();
  const notes = $('deprecateNotesInput').value.trim();

  const btn = $('btnConfirmDeprecate');
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = `<span>Saving...</span>`;
  }

  try {
    await api(`/api/assets/${assetId}/deprecate`, {
      method: 'POST',
      body: JSON.stringify({
        reason: reason,
        deprecated_at: depDate,
        notes: notes
      })
    });

    toast(`Device #${assetId} marked as Deprecated with full audit record!`, 'success');
    closeDeprecateModal();
    loadStats();
    loadAssets();
    loadRecentAssets();
    if (currentActiveView === 'logs') {
      loadAuditLogs();
    }
  } catch (err) {
    toast('Failed to deprecate device: ' + err.message, 'error');
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = `<span>Confirm &amp; Deprecate</span>`;
    }
  }
}

function handleActionStatusChange(assetId, newStatus, serial, model) {
  if (newStatus === 'Deprecated') {
    openDeprecateModal(assetId, serial, model);
  } else {
    updateStatus(assetId, newStatus);
  }
}

function handleFormStatusChange(newStatus) {
  const grpDate = $('groupDeprecatedAt');
  const grpReason = $('groupDeprecationReason');
  const isDep = (newStatus === 'Deprecated' || newStatus === 'Retired');

  if (grpDate) grpDate.style.display = isDep ? 'block' : 'none';
  if (grpReason) grpReason.style.display = isDep ? 'block' : 'none';

  if (isDep && $('deprecated_at') && !$('deprecated_at').value) {
    $('deprecated_at').value = new Date().toISOString().split('T')[0];
  }
}

// =============================================================================
// EMPLOYEE DIRECTORY, ROSTER UPLOAD, ASSIGN / DEASSIGN & VIEW MORE
// =============================================================================

function findEmployeeMatch(query) {
  if (!query) return null;
  if (typeof query === 'number' || /^\d+$/.test(String(query).trim())) {
    const idNum = Number(query);
    const byId = allEmployeesCache.find(e => e.id === idNum);
    if (byId) return byId;
  }
  const q = String(query).trim().toLowerCase();
  if (!q) return null;
  return allEmployeesCache.find(e =>
    (e.name && e.name.toLowerCase() === q) ||
    (e.email && e.email.toLowerCase() === q) ||
    (e.employee_code && e.employee_code.toLowerCase() === q)
  ) || null;
}

function renderEmployeePreviewCard(containerEl, emp) {
  if (!containerEl) return;
  if (!emp) {
    containerEl.style.display = 'none';
    containerEl.innerHTML = '';
    return;
  }
  containerEl.innerHTML = `
    <div class="emp-detail-field"><span class="emp-detail-label">Employee Name</span><span class="emp-detail-val">${escapeHtml(emp.name || '—')}${emp.employee_code ? ` <span style="color:var(--text-secondary); font-weight:500;">(${escapeHtml(emp.employee_code)})</span>` : ''}</span></div>
    <div class="emp-detail-field"><span class="emp-detail-label">Email ID</span><span class="emp-detail-val">${escapeHtml(emp.email || '—')}</span></div>
    <div class="emp-detail-field"><span class="emp-detail-label">Designation</span><span class="emp-detail-val">${escapeHtml(emp.designation || '—')}</span></div>
    <div class="emp-detail-field"><span class="emp-detail-label">Department</span><span class="emp-detail-val">${escapeHtml(emp.department || '—')}</span></div>
    <div class="emp-detail-field"><span class="emp-detail-label">Location</span><span class="emp-detail-val">${escapeHtml(emp.location || '—')}</span></div>
    <div class="emp-detail-field"><span class="emp-detail-label">Phone</span><span class="emp-detail-val">${escapeHtml(emp.phone || '—')}</span></div>
  `;
  containerEl.style.display = 'grid';
}

function applyEmployeeToAssetForm(match) {
  if ($('assigned_employee_id')) {
    $('assigned_employee_id').value = match ? match.id : '';
  }
  if ($('formEmployeeSelect')) {
    $('formEmployeeSelect').value = match ? String(match.id) : '';
  }
  if (match) {
    if ($('assigned_to')) $('assigned_to').value = match.name || '';
    if ($('department') && match.department) $('department').value = match.department;
    if ($('location') && match.location) $('location').value = match.location;
    if ($('assigned_date') && !$('assigned_date').value) {
      $('assigned_date').value = new Date().toISOString().split('T')[0];
    }
    if ($('status') && $('status').value === 'Available') {
      $('status').value = 'Assigned';
    }
    renderEmployeePreviewCard($('formFetchedEmployeeCard'), match);
  } else {
    renderEmployeePreviewCard($('formFetchedEmployeeCard'), null);
  }
}

async function onFormEmployeeDropdownChange(empId) {
  if (allEmployeesCache.length === 0) await loadEmployees();
  const match = findEmployeeMatch(empId);
  if (!empId) {
    if ($('assigned_to')) $('assigned_to').value = '';
    if ($('assigned_employee_id')) $('assigned_employee_id').value = '';
    if ($('assigned_date')) $('assigned_date').value = '';
    renderEmployeePreviewCard($('formFetchedEmployeeCard'), null);
    return;
  }
  applyEmployeeToAssetForm(match);
}

async function onFormAssignedToInput(val) {
  if (allEmployeesCache.length === 0) await loadEmployees();
  const q = (val || '').trim();
  const match = findEmployeeMatch(q);
  if (match) {
    applyEmployeeToAssetForm(match);
  } else {
    if ($('assigned_employee_id')) $('assigned_employee_id').value = '';
    if ($('formEmployeeSelect')) $('formEmployeeSelect').value = '';
    renderEmployeePreviewCard($('formFetchedEmployeeCard'), null);
    if (q && $('assigned_date') && !$('assigned_date').value) {
      $('assigned_date').value = new Date().toISOString().split('T')[0];
    }
  }
}

function populateEmployeeDatalist(employees) {
  const dl = $('employeeOptionsList');
  if (dl) {
    dl.innerHTML = employees.map(e => {
      const label = [e.designation, e.department, e.email].filter(Boolean).join(' • ');
      return `<option value="${escapeHtml(e.name)}">${escapeHtml(label)}</option>`;
    }).join('');
  }
  const sel = $('formEmployeeSelect');
  if (sel) {
    const prev = sel.value;
    sel.innerHTML = `<option value="">-- Choose from Employee Directory --</option>` +
      employees.filter(e => (e.status || 'Active') === 'Active').map(e =>
        `<option value="${e.id}">${escapeHtml(e.name)}${e.designation ? ' — ' + escapeHtml(e.designation) : ''}${e.department ? ' (' + escapeHtml(e.department) + ')' : ''}</option>`
      ).join('');
    if (prev) sel.value = prev;
  }
}

async function loadEmployees() {
  const q = $('empSearchInput') ? $('empSearchInput').value.trim() : '';
  const dept = $('empDeptSelect') ? $('empDeptSelect').value : 'All';
  const status = $('empStatusSelect') ? $('empStatusSelect').value : 'All';

  try {
    const data = await api(`/api/employees?q=${encodeURIComponent(q)}&department=${encodeURIComponent(dept)}&status=${encodeURIComponent(status)}`);
    const employees = data.employees || [];
    const total = data.total ?? employees.length;

    // Refresh full directory cache when unfiltered
    if (!q && dept === 'All' && status === 'All') {
      allEmployeesCache = employees;
      populateEmployeeDatalist(employees);
    } else if (allEmployeesCache.length === 0) {
      const full = await api('/api/employees');
      allEmployeesCache = full.employees || [];
      populateEmployeeDatalist(allEmployeesCache);
    }

    if ($('sidebarEmployeeBadge')) $('sidebarEmployeeBadge').textContent = total;
    if ($('employeesCount')) $('employeesCount').textContent = `Showing ${employees.length} of ${total} employees`;

    // Populate department filter options
    const deptSel = $('empDeptSelect');
    if (deptSel && Array.isArray(data.departments)) {
      const currentVal = deptSel.value || 'All';
      deptSel.innerHTML = `<option value="All">All Departments</option>` +
        data.departments.map(d => `<option value="${escapeHtml(d)}">${escapeHtml(d)}</option>`).join('');
      deptSel.value = data.departments.includes(currentVal) ? currentVal : 'All';
    }

    // Update KPI strip
    const activeCount = employees.filter(e => (e.status || 'Active') === 'Active').length;
    const withAssetsCount = employees.filter(e => (e.assigned_count || 0) > 0).length;
    const assignedDevicesTotal = employees.reduce((acc, e) => acc + (e.assigned_count || 0), 0);
    if ($('empStatTotal')) $('empStatTotal').textContent = total;
    if ($('empStatActive')) $('empStatActive').textContent = activeCount;
    if ($('empStatWithAssets')) $('empStatWithAssets').textContent = withAssetsCount;
    if ($('empStatAssignedDevices')) $('empStatAssignedDevices').textContent = assignedDevicesTotal;

    const tbody = $('employeesTableBody');
    if (!tbody) return;
    tbody.innerHTML = '';

    if (employees.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="7" style="text-align: center; padding: 40px; color: var(--text-secondary);">
            No employees found. Upload an employee list (.csv / .xlsx / .pdf) or click <strong>Add Employee</strong> to get started.
          </td>
        </tr>
      `;
      return;
    }

    const empFrag = document.createDocumentFragment();
    for (const emp of employees) {
      const tr = document.createElement('tr');
      const isActive = (emp.status || 'Active') !== 'Inactive';
      const assets = emp.assigned_assets || [];
      const latestDate = assets.map(x => x.assigned_date).filter(Boolean).sort().reverse()[0] || '';
      const assetChips = assets.slice(0, 2).map(a =>
        `<span class="serial-badge" style="font-size: 10.5px; margin-right: 4px;" title="${escapeHtml((a.manufacturer || '') + ' ' + (a.model || ''))}">${escapeHtml(a.serial_number || a.barcode)}</span>`
      ).join('') + (assets.length > 2 ? `<span style="font-size: 11px; color: var(--text-secondary);">+${assets.length - 2} more</span>` : '');

      tr.innerHTML = `
        <td><span class="code-badge">${escapeHtml(emp.employee_code || `#${emp.id}`)}</span></td>
        <td>
          <div style="font-weight: 600; color: var(--text-main); font-size: 13px;">${escapeHtml(emp.name)}</div>
          <div style="font-size: 11.5px; color: var(--text-secondary);">${escapeHtml(emp.email || 'No email')}</div>
        </td>
        <td>
          <div style="font-weight: 500; font-size: 12.5px; color: var(--text-main);">${escapeHtml(emp.designation || '—')}</div>
          ${emp.phone ? `<div style="font-size: 11px; color: var(--text-secondary);">${escapeHtml(emp.phone)}</div>` : ''}
        </td>
        <td>
          <div style="font-weight: 500; font-size: 12.5px;">${escapeHtml(emp.department || '—')}</div>
          <div style="font-size: 11px; color: var(--text-secondary);">${escapeHtml(emp.location || '')}</div>
        </td>
        <td>
          ${assets.length > 0
            ? `<div>${assetChips}</div><div style="font-size: 11px; color: var(--text-secondary); margin-top: 2px;">${assets.length} device(s)${latestDate ? ' • Assigned: ' + escapeHtml(latestDate) : ''}</div>`
            : `<span style="color: var(--text-muted); font-size: 12px;">No devices assigned</span>`}
        </td>
        <td style="text-align: center;">
          <span class="badge-status ${isActive ? 'available' : 'retired'}">
            <span class="dot"></span> ${escapeHtml(emp.status || 'Active')}
          </span>
        </td>
        <td style="text-align: right; white-space: nowrap;">
          <div class="table-action-group">
            <button class="btn btn-secondary btn-sm" onclick="openEmployeeDetailModal(${emp.id})" title="View more details (email, designation, assign date & devices)">
              <span>View More</span>
            </button>
            <button class="btn btn-primary btn-sm" onclick="openAssignModalForEmployee(${emp.id})" title="Assign an asset to this employee">
              <span>Assign</span>
            </button>
            <button class="btn btn-secondary btn-sm" onclick="openEmployeeFormModal(${emp.id})" title="Edit employee">
              <span>Edit</span>
            </button>
            ${isSuperAdmin() ? `
              <button class="btn btn-secondary btn-sm" onclick="openEmpResetPwdModal(${emp.id})" title="Super Admin: Reset employee portal password or send reset link">
                <span>Reset Pwd</span>
              </button>
              <button class="btn btn-danger btn-sm action-delete-btn" data-id="${emp.id}" data-name="${escapeHtml(emp.name)}" onclick="deleteEmployee(Number(this.dataset.id), this.dataset.name)" title="Delete employee">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width: 12px; height: 12px;"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
              </button>
            ` : ''}
          </div>
        </td>
      `;
      empFrag.appendChild(tr);
    }
    tbody.appendChild(empFrag);
  } catch (err) {
    toast('Failed to load employees: ' + err.message, 'error');
  }
}

function openEmpResetPwdFromDetail() {
  const modal = $('employeeDetailModal');
  const empId = modal && modal.dataset.employeeId ? Number(modal.dataset.employeeId) : null;
  if (!empId) return;
  openEmpResetPwdModal(empId);
}

function openEmpResetPwdModal(empId) {
  if (!isSuperAdmin()) {
    toast('Super Admin access required', 'error');
    return;
  }
  const emp = allEmployeesCache.find(e => Number(e.id) === Number(empId));
  if ($('empResetPwdId')) $('empResetPwdId').value = String(empId);
  if ($('empResetPwdSubtitle')) {
    $('empResetPwdSubtitle').textContent = emp
      ? `${emp.name}${emp.email ? ' • ' + emp.email : ''}`
      : `Employee #${empId}`;
  }
  if ($('empResetNewPwd')) $('empResetNewPwd').value = '';
  if ($('empResetConfirmPwd')) $('empResetConfirmPwd').value = '';
  if ($('empResetNotifyEmail')) $('empResetNotifyEmail').checked = Boolean(emp && emp.email);
  if ($('empResetPasswordModal')) $('empResetPasswordModal').classList.add('active');
}

function closeEmpResetPwdModal() {
  if ($('empResetPasswordModal')) $('empResetPasswordModal').classList.remove('active');
}

function generateEmpResetPassword() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789';
  const syms = '@#$!%&*';
  let pwd = 'Emp' + syms[Math.floor(Math.random() * syms.length)];
  const arr = new Uint32Array(10);
  crypto.getRandomValues(arr);
  for (let i = 0; i < arr.length; i++) pwd += chars[arr[i] % chars.length];
  if ($('empResetNewPwd')) $('empResetNewPwd').value = pwd;
  if ($('empResetConfirmPwd')) $('empResetConfirmPwd').value = pwd;
}

async function submitEmpResetPasswordDirect(e) {
  e.preventDefault();
  const empId = Number($('empResetPwdId')?.value || 0);
  const pwd = $('empResetNewPwd')?.value.trim() || '';
  const confirmPwd = $('empResetConfirmPwd')?.value.trim() || '';
  if (!empId) return;
  if (pwd !== confirmPwd) {
    toast('Passwords do not match', 'error');
    return;
  }
  const btn = $('btnEmpSetPwdSubmit');
  if (btn) btn.disabled = true;
  try {
    const res = await api(`/api/employees/${empId}/reset-password`, {
      method: 'POST',
      body: JSON.stringify({
        mode: 'set',
        new_password: pwd,
        notify_email: Boolean($('empResetNotifyEmail')?.checked),
      }),
    });
    toast(res.message || 'Employee password reset!', 'success');
    closeEmpResetPwdModal();
  } catch (err) {
    toast(err.message || 'Failed to reset employee password', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function sendEmpResetLinkFromModal() {
  const empId = Number($('empResetPwdId')?.value || 0);
  if (!empId) return;
  const btn = $('btnEmpSendLink');
  if (btn) btn.disabled = true;
  try {
    const res = await api(`/api/employees/${empId}/reset-password`, {
      method: 'POST',
      body: JSON.stringify({ mode: 'link' }),
    });
    if (res && res.email_status === 'queued') {
      toast(res.message || 'Reset link emailed to employee!', 'success');
      closeEmpResetPwdModal();
    } else if (res && res.reset_url) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(res.reset_url).catch(() => {});
      }
      prompt(`Copy password reset link for ${res.username} (valid 24h):`, res.reset_url);
      toast(res.message || 'Reset link generated!', 'info');
      closeEmpResetPwdModal();
    }
  } catch (err) {
    toast(err.message || 'Failed to send reset link', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

function handleEmpSearchInput() {
  clearTimeout(empSearchDebounce);
  empSearchDebounce = setTimeout(loadEmployees, 250);
}

async function handleEmployeeUpload(event) {
  const file = event && event.target && event.target.files ? event.target.files[0] : null;
  if (!file) return;

  const banner = $('empUploadStatusBanner');
  if (banner) {
    banner.style.display = 'none';
    banner.textContent = '';
  }

  let uploadPct = 0;
  let bytesLoaded = 0;
  let bytesTotal = file.size || 0;
  renderImportProgressBox('empImportProgressBox', {
    phaseLabel: `Uploading "${file.name}"...`,
    uploadPct: 0,
    bytesLoaded: 0,
    bytesTotal,
    processedRows: 0,
    totalRows: 0,
    rowPct: 0,
    affectedRows: 0,
    added: 0,
    updated: 0,
    skipped: 0,
    overallPct: 0,
    done: false,
  });

  try {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('stream', '1');

    const data = await uploadWithLiveProgress('/api/employees/upload', fd, {
      onUploadProgress: (pct, loaded, total) => {
        uploadPct = pct;
        bytesLoaded = loaded;
        bytesTotal = total || bytesTotal;
        renderImportProgressBox('empImportProgressBox', {
          phaseLabel: uploadPct < 100 ? `Uploading "${file.name}" (${uploadPct}%)...` : 'Parsing & importing employee rows...',
          uploadPct,
          bytesLoaded,
          bytesTotal,
          processedRows: 0,
          totalRows: 0,
          rowPct: 0,
          affectedRows: 0,
          added: 0,
          updated: 0,
          skipped: 0,
          overallPct: Math.round(uploadPct * 0.25),
          done: false,
        });
      },
      onServerProgress: (evt) => {
        const rowPct = Number(evt.percent || 0);
        renderImportProgressBox('empImportProgressBox', {
          phaseLabel: evt.total_rows ? `Importing rows (${evt.processed_rows}/${evt.total_rows})...` : 'Preparing employee rows...',
          uploadPct: 100,
          bytesLoaded: bytesTotal,
          bytesTotal,
          processedRows: Number(evt.processed_rows || 0),
          totalRows: Number(evt.total_rows || 0),
          rowPct,
          affectedRows: Number(evt.affected_rows || 0),
          added: Number(evt.added || 0),
          updated: Number(evt.updated || 0),
          skipped: Number(evt.skipped || 0),
          overallPct: Math.min(99, 25 + Math.round(rowPct * 0.75)),
          done: false,
        });
      }
    });

    renderImportProgressBox('empImportProgressBox', {
      phaseLabel: 'Employee import complete',
      uploadPct: 100,
      bytesLoaded: bytesTotal,
      bytesTotal,
      processedRows: Number(data.processed_rows ?? data.parsed_count ?? 0),
      totalRows: Number(data.total_rows ?? data.parsed_count ?? 0),
      rowPct: 100,
      affectedRows: Number(data.affected_rows ?? ((data.added || 0) + (data.updated || 0))),
      added: Number(data.added || 0),
      updated: Number(data.updated || 0),
      skipped: Number(data.skipped || 0),
      overallPct: 100,
      done: true,
    });

    if (banner) {
      banner.className = 'bill-status-banner success';
      banner.textContent = data.message || `Imported ${data.added} new, updated ${data.updated} employees (${(data.added || 0) + (data.updated || 0)} rows affected)`;
      banner.style.display = 'flex';
    }
    toast(data.message || 'Employee list imported!', 'success');
    await loadEmployees();
    loadAssets();
  } catch (err) {
    if ($('empImportProgressBox')) $('empImportProgressBox').style.display = 'none';
    if (banner) {
      banner.className = 'bill-status-banner error';
      banner.textContent = `Import failed: ${err.message}`;
      banner.style.display = 'flex';
    }
    toast('Import failed: ' + err.message, 'error');
  } finally {
    event.target.value = '';
  }
}

function openEmployeeFormModal(empId = null) {
  const modal = $('employeeFormModal');
  if (!modal) return;
  $('employeeForm').reset();
  $('empFormId').value = empId ? String(empId) : '';

  if (empId) {
    const emp = allEmployeesCache.find(e => e.id === empId);
    if ($('empFormModalTitle')) $('empFormModalTitle').textContent = `Edit Employee — ${emp ? emp.name : '#' + empId}`;
    if (emp) {
      $('emp_name').value = emp.name || '';
      $('emp_code').value = emp.employee_code || '';
      $('emp_email').value = emp.email || '';
      $('emp_phone').value = emp.phone || '';
      $('emp_designation').value = emp.designation || '';
      $('emp_department').value = emp.department || '';
      $('emp_location').value = emp.location || '';
      $('emp_joining_date').value = emp.joining_date || '';
      $('emp_status').value = emp.status || 'Active';
      $('emp_notes').value = emp.notes || '';
    }
  } else {
    if ($('empFormModalTitle')) $('empFormModalTitle').textContent = 'Add Employee';
    $('emp_status').value = 'Active';
  }
  modal.classList.add('active');
}

function closeEmployeeFormModal() {
  const modal = $('employeeFormModal');
  if (modal) modal.classList.remove('active');
}

async function saveEmployee(e) {
  e.preventDefault();
  const empId = $('empFormId').value.trim();
  const payload = {
    name: $('emp_name').value.trim(),
    employee_code: $('emp_code').value.trim(),
    email: $('emp_email').value.trim(),
    phone: $('emp_phone').value.trim(),
    designation: $('emp_designation').value.trim(),
    department: $('emp_department').value.trim(),
    location: $('emp_location').value.trim(),
    joining_date: $('emp_joining_date').value.trim(),
    status: $('emp_status').value,
    notes: $('emp_notes').value.trim(),
  };
  if (!payload.name) {
    toast('Employee full name is required', 'error');
    return;
  }
  if (!/^\d{10}$/.test(payload.phone)) {
    toast('Phone number must contain exactly 10 digits', 'error');
    $('emp_phone').focus();
    return;
  }

  const btn = $('btnSaveEmployee');
  if (btn) btn.disabled = true;
  try {
    if (empId) {
      await api(`/api/employees/${empId}`, { method: 'PUT', body: JSON.stringify(payload) });
      toast(`Employee '${payload.name}' updated`, 'success');
    } else {
      await api('/api/employees', { method: 'POST', body: JSON.stringify(payload) });
      toast(`Employee '${payload.name}' added`, 'success');
    }
    closeEmployeeFormModal();
    await loadEmployees();
    loadAssets();
  } catch (err) {
    toast('Failed to save employee: ' + err.message, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

// =============================================================================
// ACCOUNT SECURITY, PASSWORD CHANGE & TOTP 2FA MODAL
// =============================================================================

async function openAccountSecurityModal() {
  if ($('changePasswordForm')) $('changePasswordForm').reset();
  if ($('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'none';
  if ($('mfaVerifyCode')) $('mfaVerifyCode').value = '';
  if ($('mfaVerifyPassword')) $('mfaVerifyPassword').value = '';
  if ($('mfaDisablePassword')) $('mfaDisablePassword').value = '';
  if ($('mfaDisableCode')) $('mfaDisableCode').value = '';
  if ($('accountSecurityModal')) $('accountSecurityModal').classList.add('active');
  await refreshMfaUiState();
}

function closeAccountSecurityModal() {
  if ($('accountSecurityModal')) $('accountSecurityModal').classList.remove('active');
}

async function refreshMfaUiState() {
  try {
    const res = await api('/api/auth/mfa/status');
    const enabled = Boolean(res && res.mfa_enabled);
    if ($('mfaStatusBadge')) {
      $('mfaStatusBadge').className = `badge-status ${enabled ? 'available' : 'retired'}`;
      $('mfaStatusBadge').innerHTML = `<span class="dot"></span> ${enabled ? 'Enabled' : 'Disabled'}`;
    }
    if ($('mfaSetupActionBox')) $('mfaSetupActionBox').style.display = enabled ? 'none' : 'block';
    if ($('mfaDisableBox')) $('mfaDisableBox').style.display = enabled ? 'block' : 'none';
    if (enabled && $('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'none';
  } catch (e) {}
}

async function submitChangePasswordForm(event) {
  if (event) event.preventDefault();
  const current_password = $('sec_current_password') ? $('sec_current_password').value : '';
  const new_password = $('sec_new_password') ? $('sec_new_password').value : '';
  const btn = $('btnSaveOwnPassword');
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password })
    });
    toast(res.message || 'Password updated successfully', 'success');
    if ($('changePasswordForm')) $('changePasswordForm').reset();
  } catch (err) {
    toast(err.message || 'Password update failed', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function triggerLogoutAllDevices() {
  if (!confirm('Sign out all active browser sessions on every device including this one?')) return;
  try {
    const res = await api('/api/auth/logout-all', { method: 'POST', body: JSON.stringify({}) });
    toast(res.message || 'All sessions invalidated', 'info');
    window.location.href = res.redirect || '/login';
  } catch (err) {}
}

async function startMfaSetup() {
  try {
    const res = await api('/api/auth/mfa/setup', { method: 'POST', body: JSON.stringify({}) });
    if ($('mfaSecretText')) $('mfaSecretText').textContent = res.secret || '';
    if ($('mfaQrImg') && res.qr_data_uri) $('mfaQrImg').src = res.qr_data_uri;
    if ($('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'block';
    toast('Scan QR code with your Authenticator app and enter the 6-digit code', 'info');
  } catch (err) {}
}

async function confirmEnableMfa() {
  const code = $('mfaVerifyCode') ? $('mfaVerifyCode').value.trim() : '';
  const password = $('mfaVerifyPassword') ? $('mfaVerifyPassword').value : '';
  if (!code || !password) {
    toast('Enter both 6-digit code and current password', 'error');
    return;
  }
  try {
    const res = await api('/api/auth/mfa/enable', {
      method: 'POST',
      body: JSON.stringify({ code, password })
    });
    toast(res.message || 'Two-Factor Authentication enabled!', 'success');
    await refreshMfaUiState();
  } catch (err) {}
}

async function submitDisableMfa() {
  const password = $('mfaDisablePassword') ? $('mfaDisablePassword').value : '';
  const code = $('mfaDisableCode') ? $('mfaDisableCode').value.trim() : '';
  if (!password || !code) {
    toast('Enter current password and 6-digit code to disable 2FA', 'error');
    return;
  }
  try {
    const res = await api('/api/auth/mfa/disable', {
      method: 'POST',
      body: JSON.stringify({ password, code })
    });
    toast(res.message || 'Two-Factor Authentication disabled', 'info');
    await refreshMfaUiState();
  } catch (err) {}
}

async function deleteEmployee(empId, name) {
  if (!confirm(`Delete employee "${name}" and their linked portal login? Assigned asset records and audit history will remain.`)) {
    return;
  }
  try {
    await api(`/api/employees/${empId}`, { method: 'DELETE' });
    toast(`Employee '${name}' deleted`, 'info');
    await loadEmployees();
    loadAssets();
  } catch (err) {
    toast('Delete failed: ' + err.message, 'error');
  }
}

function openDeleteAllAssetsModal() {
  if (!isSuperAdmin()) {
    toast('Super Admin access required to delete all devices', 'error');
    return;
  }
  const count = allAssetsCache.length || lastStatsTotal || 0;
  if ($('deleteAllAssetsWarning')) {
    $('deleteAllAssetsWarning').innerHTML = `<strong>Permanent Action:</strong> You are about to remove all <strong>${count}</strong> registered device(s) and their unreferenced bill files from the catalog.`;
  }
  if ($('deleteAllClearLogsCheckbox')) $('deleteAllClearLogsCheckbox').checked = false;
  if ($('deleteAllConfirmInput')) $('deleteAllConfirmInput').value = '';
  if ($('btnConfirmDeleteAllAssets')) $('btnConfirmDeleteAllAssets').disabled = true;
  if ($('deleteAllAssetsModal')) $('deleteAllAssetsModal').classList.add('active');
}

function closeDeleteAllAssetsModal() {
  if ($('deleteAllAssetsModal')) $('deleteAllAssetsModal').classList.remove('active');
}

function onDeleteAllConfirmInput(val) {
  const ok = (val || '').trim().toUpperCase() === 'DELETE ALL';
  if ($('btnConfirmDeleteAllAssets')) {
    $('btnConfirmDeleteAllAssets').disabled = !ok;
  }
}

async function confirmDeleteAllAssets(event) {
  if (event) event.preventDefault();
  if (!isSuperAdmin()) return;
  const confirm_text = $('deleteAllConfirmInput') ? $('deleteAllConfirmInput').value.trim() : '';
  const clear_logs = Boolean($('deleteAllClearLogsCheckbox') && $('deleteAllClearLogsCheckbox').checked);
  if (confirm_text.toUpperCase() !== 'DELETE ALL') {
    toast('Please type DELETE ALL to confirm', 'error');
    return;
  }
  const btn = $('btnConfirmDeleteAllAssets');
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/assets/delete-all', {
      method: 'POST',
      body: JSON.stringify({ confirm_text, clear_logs })
    });
    toast(res.message || 'All devices deleted', 'info');
    closeDeleteAllAssetsModal();
    if ($('assetId') && $('assetId').value) clearForm();
    await Promise.all([loadStats(), loadAssets(), loadRecentAssets()]);
  } catch (err) {
    toast('Bulk delete failed: ' + err.message, 'error');
    if (btn) btn.disabled = false;
  }
}

// View More Employee Details Modal (from Employees table OR Asset Inventory row)
async function openEmployeeDetailFromAsset(assetId) {
  let asset = allAssetsCache.find(a => a.id === assetId);
  if (!asset) {
    try {
      const res = await api(`/api/assets/${assetId}`);
      asset = res.asset;
    } catch (e) {
      toast('Could not load asset assignment details', 'error');
      return;
    }
  }
  if (!asset) return;

  if (asset.assigned_employee && asset.assigned_employee.id) {
    if (!isAdminOrAbove()) {
      const emp = asset.assigned_employee;
      renderEmployeeDetailModalContent({
        ...emp,
        assigned_assets: allAssetsCache.filter(x =>
          x.assigned_employee_id === emp.id ||
          (x.assigned_to || '').toLowerCase() === (emp.name || asset.assigned_to || '').toLowerCase()
        )
      }, asset);
      return;
    }
    await openEmployeeDetailModal(asset.assigned_employee.id, asset);
    return;
  }

  // Fallback if assigned employee is an ad-hoc name not yet in employees directory
  renderEmployeeDetailModalContent({
    id: null,
    name: asset.assigned_to || 'Unassigned',
    email: 'Not in employee directory',
    designation: '—',
    department: asset.department || '—',
    location: asset.location || '—',
    phone: '—',
    employee_code: '—',
    joining_date: '—',
    status: 'Ad-hoc',
    assigned_assets: allAssetsCache.filter(x => (x.assigned_to || '').toLowerCase() === (asset.assigned_to || '').toLowerCase())
  }, asset);
}

async function openEmployeeDetailModal(empId, focusAsset = null) {
  if (allEmployeesCache.length === 0) {
    await loadEmployees();
  }
  let emp = allEmployeesCache.find(e => e.id === empId);
  if (!emp) {
    await loadEmployees();
    emp = allEmployeesCache.find(e => e.id === empId);
  }
  if (!emp) {
    toast('Employee record not found', 'error');
    return;
  }
  renderEmployeeDetailModalContent(emp, focusAsset);
}

function renderEmployeeDetailModalContent(emp, focusAsset = null) {
  const modal = $('employeeDetailModal');
  if (!modal) return;
  modal.dataset.employeeId = String(emp.id || '');

  const isActive = (emp.status || 'Active') !== 'Inactive';
  if ($('empDetailName')) $('empDetailName').textContent = emp.name || 'Employee';
  if ($('empDetailSubtitle')) {
    $('empDetailSubtitle').textContent = [
      emp.employee_code ? `ID: ${emp.employee_code}` : null,
      emp.designation || null,
      emp.department || null
    ].filter(Boolean).join(' • ') || 'Employee Profile';
  }
  if ($('empDetailStatusBadge')) {
    $('empDetailStatusBadge').className = `badge-status ${isActive ? 'available' : 'retired'}`;
    $('empDetailStatusBadge').innerHTML = `<span class="dot"></span> ${escapeHtml(emp.status || 'Active')}`;
  }

  const assets = emp.assigned_assets || [];
  const assignDateDisplay = (focusAsset && focusAsset.assigned_date) ||
    assets.map(a => a.assigned_date).filter(Boolean).sort().reverse()[0] || '—';

  const grid = $('empDetailInfoGrid');
  if (grid) {
    grid.innerHTML = `
      <div class="emp-detail-field"><span class="emp-detail-label">Email ID</span><span class="emp-detail-val">${escapeHtml(emp.email || '—')}</span></div>
      <div class="emp-detail-field"><span class="emp-detail-label">Designation</span><span class="emp-detail-val">${escapeHtml(emp.designation || '—')}</span></div>
      <div class="emp-detail-field"><span class="emp-detail-label">Assign Date</span><span class="emp-detail-val">${escapeHtml(assignDateDisplay)}</span></div>
      <div class="emp-detail-field"><span class="emp-detail-label">Department</span><span class="emp-detail-val">${escapeHtml(emp.department || '—')}</span></div>
      <div class="emp-detail-field"><span class="emp-detail-label">Office Location</span><span class="emp-detail-val">${escapeHtml(emp.location || '—')}</span></div>
      <div class="emp-detail-field"><span class="emp-detail-label">Phone / Contact</span><span class="emp-detail-val">${escapeHtml(emp.phone || '—')}</span></div>
      <div class="emp-detail-field"><span class="emp-detail-label">Employee Code</span><span class="emp-detail-val">${escapeHtml(emp.employee_code || '—')}</span></div>
      <div class="emp-detail-field"><span class="emp-detail-label">Joining Date</span><span class="emp-detail-val">${escapeHtml(emp.joining_date || '—')}</span></div>
      <div class="emp-detail-field"><span class="emp-detail-label">Total Assigned</span><span class="emp-detail-val">${assets.length} Device(s)</span></div>
    `;
  }

  const assignBtn = $('btnEmpDetailAssignAsset');
  if (assignBtn) {
    if (emp.id && isAdminOrAbove()) {
      assignBtn.style.display = 'inline-flex';
      assignBtn.onclick = () => {
        closeEmployeeDetailModal();
        openAssignModalForEmployee(emp.id);
      };
    } else {
      assignBtn.style.display = 'none';
    }
  }

  const container = $('empDetailAssetsContainer');
  if (container) {
    if (assets.length === 0) {
      container.innerHTML = `<div style="padding: 24px; text-align: center; color: var(--text-secondary); font-size: 13px;">No devices currently assigned to this employee.</div>`;
    } else {
      container.innerHTML = `
        <table class="enterprise-table" style="font-size: 12.5px;">
          <thead>
            <tr>
              <th>Serial / Tag</th>
              <th>Device &amp; Model</th>
              <th>Assign Date</th>
              <th>Status</th>
              <th style="text-align: right;">Action</th>
            </tr>
          </thead>
          <tbody>
            ${assets.map(a => `
              <tr>
                <td><span class="serial-badge">${escapeHtml(a.serial_number || a.barcode)}</span></td>
                <td>
                  <div style="font-weight: 600;">${escapeHtml(a.manufacturer || '')} ${escapeHtml(a.model || '')}</div>
                  <div style="font-size: 11px; color: var(--text-secondary);">${escapeHtml(a.asset_type || 'Device')}</div>
                </td>
                <td style="font-weight: 600;">${escapeHtml(a.assigned_date || '—')}</td>
                <td><span class="badge-status assigned"><span class="dot"></span> ${escapeHtml(a.status || 'Assigned')}</span></td>
                <td style="text-align: right;">
                  ${isAdminOrAbove()
                    ? `<button type="button" class="btn-mini-action danger" data-id="${a.id}" data-emp="${escapeHtml(emp.name)}" data-serial="${escapeHtml(a.serial_number || a.barcode)}" data-reopen="${emp.id || ''}" onclick="directDeassignAsset(Number(this.dataset.id), this.dataset.emp, this.dataset.serial, this.dataset.reopen ? Number(this.dataset.reopen) : null)">Deassign</button>`
                    : '<span style="font-size: 11px; color: var(--text-muted);">Assigned</span>'}
                </td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      `;
    }
  }

  modal.classList.add('active');
}

function closeEmployeeDetailModal() {
  const modal = $('employeeDetailModal');
  if (modal) modal.classList.remove('active');
}

// Direct Assign Modal (Mode 1: from Asset row -> pick Employee; Mode 2: from Employee row -> pick Asset)
async function openAssignModalForAsset(assetId) {
  if (allEmployeesCache.length === 0) await loadEmployees();
  let asset = allAssetsCache.find(a => a.id === assetId);
  if (!asset) {
    const res = await api(`/api/assets/${assetId}`);
    asset = res.asset;
  }
  if (!asset) return;

  $('assignModalMode').value = 'asset';
  $('assignTargetAssetId').value = asset.id;
  $('assignTargetEmployeeId').value = '';
  if ($('assignModalTitle')) $('assignModalTitle').textContent = `Assign Asset #${asset.id}`;
  if ($('assignContextBanner')) {
    $('assignContextBanner').innerHTML = `<strong>Device:</strong> ${escapeHtml(asset.serial_number || asset.barcode)} &bull; ${escapeHtml(asset.manufacturer || '')} ${escapeHtml(asset.model || '')}`;
  }

  $('assignPickEmployeeGroup').style.display = 'block';
  $('assignManualNameGroup').style.display = 'block';
  $('assignPickAssetGroup').style.display = 'none';

  const empSel = $('assignSelectEmployee');
  empSel.innerHTML = `<option value="">-- Choose an employee or enter manually below --</option>` +
    allEmployeesCache.filter(e => (e.status || 'Active') === 'Active').map(e =>
      `<option value="${e.id}">${escapeHtml(e.name)}${e.designation ? ' — ' + escapeHtml(e.designation) : ''}${e.department ? ' (' + escapeHtml(e.department) + ')' : ''}</option>`
    ).join('');
  $('assignManualName').value = '';
  $('assignDeptInput').value = '';
  $('assignLocationInput').value = '';
  $('assignDateInput').value = new Date().toISOString().split('T')[0];
  renderEmployeePreviewCard($('assignFetchedEmployeeCard'), null);

  $('assignAssetModal').classList.add('active');
}

async function openAssignModalForEmployee(empId) {
  if (allEmployeesCache.length === 0) await loadEmployees();
  if (allAssetsCache.length === 0) await loadAssets();
  const emp = allEmployeesCache.find(e => e.id === empId);
  if (!emp) return;

  $('assignModalMode').value = 'employee';
  $('assignTargetAssetId').value = '';
  $('assignTargetEmployeeId').value = emp.id;
  if ($('assignModalTitle')) $('assignModalTitle').textContent = `Assign Asset to ${emp.name}`;
  if ($('assignContextBanner')) {
    $('assignContextBanner').innerHTML = `<strong>Employee:</strong> ${escapeHtml(emp.name)}${emp.designation ? ' • ' + escapeHtml(emp.designation) : ''}${emp.email ? ' (' + escapeHtml(emp.email) + ')' : ''}`;
  }

  $('assignPickEmployeeGroup').style.display = 'none';
  $('assignManualNameGroup').style.display = 'none';
  $('assignPickAssetGroup').style.display = 'block';

  const sortedAssets = [...allAssetsCache].sort((a, b) => {
    const aAvail = (!a.assigned_to && a.status === 'Available') ? 0 : 1;
    const bAvail = (!b.assigned_to && b.status === 'Available') ? 0 : 1;
    return aAvail - bAvail || b.id - a.id;
  });
  $('assignSelectAsset').innerHTML = sortedAssets.map(a =>
    `<option value="${a.id}">#${a.id} ${escapeHtml(a.serial_number || a.barcode)} — ${escapeHtml(a.manufacturer || '')} ${escapeHtml(a.model || '')} [${escapeHtml(a.status || 'Available')}${a.assigned_to ? ': ' + escapeHtml(a.assigned_to) : ''}]</option>`
  ).join('');

  $('assignDeptInput').value = emp.department || '';
  $('assignLocationInput').value = emp.location || '';
  $('assignDateInput').value = new Date().toISOString().split('T')[0];
  renderEmployeePreviewCard($('assignFetchedEmployeeCard'), emp);

  $('assignAssetModal').classList.add('active');
}

function onAssignEmployeeSelectChange() {
  const empId = parseInt($('assignSelectEmployee').value || '', 10);
  const emp = allEmployeesCache.find(e => e.id === empId);
  if (emp) {
    $('assignManualName').value = emp.name || '';
    $('assignDeptInput').value = emp.department || '';
    $('assignLocationInput').value = emp.location || '';
    renderEmployeePreviewCard($('assignFetchedEmployeeCard'), emp);
  } else {
    renderEmployeePreviewCard($('assignFetchedEmployeeCard'), null);
  }
}

function onAssignManualNameInput(val) {
  const emp = findEmployeeMatch(val);
  if (emp) {
    if ($('assignSelectEmployee')) $('assignSelectEmployee').value = String(emp.id);
    $('assignDeptInput').value = emp.department || '';
    $('assignLocationInput').value = emp.location || '';
    renderEmployeePreviewCard($('assignFetchedEmployeeCard'), emp);
  } else {
    if ($('assignSelectEmployee')) $('assignSelectEmployee').value = '';
    renderEmployeePreviewCard($('assignFetchedEmployeeCard'), null);
  }
}

function closeAssignAssetModal() {
  const modal = $('assignAssetModal');
  if (modal) modal.classList.remove('active');
}

async function submitDirectAssign() {
  const mode = $('assignModalMode').value;
  const assignDate = $('assignDateInput').value.trim() || new Date().toISOString().split('T')[0];
  const dept = $('assignDeptInput').value.trim();
  const loc = $('assignLocationInput').value.trim();

  let assetId = $('assignTargetAssetId').value;
  let empId = $('assignTargetEmployeeId').value;
  let manualName = '';

  if (mode === 'asset') {
    empId = $('assignSelectEmployee').value;
    manualName = $('assignManualName').value.trim();
    if (!empId && !manualName) {
      toast('Please select an employee or enter an assignee name', 'error');
      return;
    }
  } else {
    assetId = $('assignSelectAsset').value;
    if (!assetId) {
      toast('Please select an asset to assign', 'error');
      return;
    }
  }

  const btn = $('btnConfirmAssignAsset');
  if (btn) btn.disabled = true;
  try {
    const res = await api(`/api/assets/${assetId}/assign`, {
      method: 'POST',
      body: JSON.stringify({
        action: 'assign',
        employee_id: empId || null,
        assigned_to: manualName,
        assigned_date: assignDate,
        department: dept,
        location: loc,
      })
    });
    toast(res.message || 'Asset assigned successfully!', 'success');
    showEmployeeInviteFeedback(res.employee_notification);
    closeAssignAssetModal();
    await Promise.all([loadStats(), loadAssets(), loadEmployees(), loadRecentAssets()]);
  } catch (err) {
    toast('Assign failed: ' + err.message, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

// =============================================================================
// ACCOUNT SECURITY, PASSWORD CHANGE & TOTP 2FA MODAL
// =============================================================================

async function openAccountSecurityModal() {
  if ($('changePasswordForm')) $('changePasswordForm').reset();
  if ($('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'none';
  if ($('mfaVerifyCode')) $('mfaVerifyCode').value = '';
  if ($('mfaVerifyPassword')) $('mfaVerifyPassword').value = '';
  if ($('mfaDisablePassword')) $('mfaDisablePassword').value = '';
  if ($('mfaDisableCode')) $('mfaDisableCode').value = '';
  if ($('accountSecurityModal')) $('accountSecurityModal').classList.add('active');
  await refreshMfaUiState();
}

function closeAccountSecurityModal() {
  if ($('accountSecurityModal')) $('accountSecurityModal').classList.remove('active');
}

async function refreshMfaUiState() {
  try {
    const res = await api('/api/auth/mfa/status');
    const enabled = Boolean(res && res.mfa_enabled);
    if ($('mfaStatusBadge')) {
      $('mfaStatusBadge').className = `badge-status ${enabled ? 'available' : 'retired'}`;
      $('mfaStatusBadge').innerHTML = `<span class="dot"></span> ${enabled ? 'Enabled' : 'Disabled'}`;
    }
    if ($('mfaSetupActionBox')) $('mfaSetupActionBox').style.display = enabled ? 'none' : 'block';
    if ($('mfaDisableBox')) $('mfaDisableBox').style.display = enabled ? 'block' : 'none';
    if (enabled && $('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'none';
  } catch (e) {}
}

async function submitChangePasswordForm(event) {
  if (event) event.preventDefault();
  const current_password = $('sec_current_password') ? $('sec_current_password').value : '';
  const new_password = $('sec_new_password') ? $('sec_new_password').value : '';
  const btn = $('btnSaveOwnPassword');
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password })
    });
    toast(res.message || 'Password updated successfully', 'success');
    if ($('changePasswordForm')) $('changePasswordForm').reset();
  } catch (err) {
    toast(err.message || 'Password update failed', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function triggerLogoutAllDevices() {
  if (!confirm('Sign out all active browser sessions on every device including this one?')) return;
  try {
    const res = await api('/api/auth/logout-all', { method: 'POST', body: JSON.stringify({}) });
    toast(res.message || 'All sessions invalidated', 'info');
    window.location.href = res.redirect || '/login';
  } catch (err) {}
}

async function startMfaSetup() {
  try {
    const res = await api('/api/auth/mfa/setup', { method: 'POST', body: JSON.stringify({}) });
    if ($('mfaSecretText')) $('mfaSecretText').textContent = res.secret || '';
    if ($('mfaQrImg') && res.qr_data_uri) $('mfaQrImg').src = res.qr_data_uri;
    if ($('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'block';
    toast('Scan QR code with your Authenticator app and enter the 6-digit code', 'info');
  } catch (err) {}
}

async function confirmEnableMfa() {
  const code = $('mfaVerifyCode') ? $('mfaVerifyCode').value.trim() : '';
  const password = $('mfaVerifyPassword') ? $('mfaVerifyPassword').value : '';
  if (!code || !password) {
    toast('Enter both 6-digit code and current password', 'error');
    return;
  }
  try {
    const res = await api('/api/auth/mfa/enable', {
      method: 'POST',
      body: JSON.stringify({ code, password })
    });
    toast(res.message || 'Two-Factor Authentication enabled!', 'success');
    await refreshMfaUiState();
  } catch (err) {}
}

async function submitDisableMfa() {
  const password = $('mfaDisablePassword') ? $('mfaDisablePassword').value : '';
  const code = $('mfaDisableCode') ? $('mfaDisableCode').value.trim() : '';
  if (!password || !code) {
    toast('Enter current password and 6-digit code to disable 2FA', 'error');
    return;
  }
  try {
    const res = await api('/api/auth/mfa/disable', {
      method: 'POST',
      body: JSON.stringify({ password, code })
    });
    toast(res.message || 'Two-Factor Authentication disabled', 'info');
    await refreshMfaUiState();
  } catch (err) {}
}

async function directDeassignAsset(assetId, empName, serialDisplay, reopenEmpId = null) {
  if (!confirm(`Deassign device ${serialDisplay} from ${empName} and return it to Available stock?`)) {
    return;
  }
  try {
    const res = await api(`/api/assets/${assetId}/assign`, {
      method: 'POST',
      body: JSON.stringify({ action: 'deassign' })
    });
    toast(res.message || `Device ${serialDisplay} deassigned`, 'info');
    showEmployeeInviteFeedback(res.employee_notification);
    await Promise.all([loadStats(), loadAssets(), loadEmployees(), loadRecentAssets()]);
    if (reopenEmpId && $('employeeDetailModal')?.classList.contains('active')) {
      await openEmployeeDetailModal(reopenEmpId);
    } else if ($('employeeDetailModal')?.classList.contains('active')) {
      closeEmployeeDetailModal();
    }
  } catch (err) {
    toast('Deassign failed: ' + err.message, 'error');
  }
}

// =============================================================================
// USER ACCOUNTS & ROLE ACCESS MANAGEMENT (SUPER ADMIN ONLY)
// =============================================================================

let allUsersCache = [];
let userModalEmployeesCache = [];
let currentUserRoleFilter = 'all';
let userSearchDebounce = null;

function formatRoleLabel(role) {
  if (role === 'super_admin') return 'Super Admin';
  if (role === 'admin') return 'Admin';
  return 'User';
}

function setUserRoleFilter(role) {
  currentUserRoleFilter = role || 'all';
  document.querySelectorAll('[data-user-role]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.userRole === currentUserRoleFilter);
  });
  loadUsers();
}

function handleUserSearchInput() {
  clearTimeout(userSearchDebounce);
  userSearchDebounce = setTimeout(loadUsers, 220);
}

async function loadUsers() {
  if (!isSuperAdmin()) return;
  const tbody = $('usersTableBody');
  const q = $('userSearchInput') ? $('userSearchInput').value.trim() : '';
  try {
    const data = await api(`/api/users?q=${encodeURIComponent(q)}&role=${encodeURIComponent(currentUserRoleFilter)}`);
    const users = data.users || [];
    allUsersCache = users;
    userModalEmployeesCache = data.employees || [];
    populateUserEmployeeDropdown();

    if ($('usersCountLabel')) {
      $('usersCountLabel').textContent = `Showing ${users.length} account${users.length === 1 ? '' : 's'}`;
    }

    // Update KPI counters using unfiltered counts if viewing 'all' & no search
    if (currentUserRoleFilter === 'all' && !q) {
      if ($('userStatTotal')) $('userStatTotal').textContent = users.length;
      if ($('userStatSuperAdmin')) $('userStatSuperAdmin').textContent = users.filter(u => u.role === 'super_admin').length;
      if ($('userStatAdmin')) $('userStatAdmin').textContent = users.filter(u => u.role === 'admin').length;
      if ($('userStatUser')) $('userStatUser').textContent = users.filter(u => u.role === 'user').length;
    }

    if (!tbody) return;
    tbody.innerHTML = '';

    if (users.length === 0) {
      tbody.innerHTML = `
        <tr>
          <td colspan="6" style="text-align: center; padding: 36px; color: var(--text-secondary);">
            No user accounts match your search/filter.
          </td>
        </tr>
      `;
      return;
    }

    const usersFrag = document.createDocumentFragment();
    for (const u of users) {
      const tr = document.createElement('tr');
      const isSelf = CURRENT_USER && CURRENT_USER.id && CURRENT_USER.id === u.id;
      const roleDesc = u.role === 'super_admin'
        ? 'Full access + Delete + Users'
        : (u.role === 'admin' ? 'Modify & Assign (No Delete)' : 'View Own Assigned Assets Only');

      const visibleAssetsHtml = u.role === 'user'
        ? `<span class="code-badge">${u.assigned_assets_count || 0} asset(s)</span>`
        : `<span style="font-size: 12px; color: var(--text-secondary);">All Organization Assets</span>`;

      const linkedEmpHtml = u.employee_name
        ? `<div style="font-weight: 600; font-size: 12.5px;">${escapeHtml(u.employee_name)}</div>
           <div style="font-size: 11px; color: var(--text-secondary);">${escapeHtml([u.employee_code, u.designation, u.department].filter(Boolean).join(' • '))}</div>`
        : `<span style="font-size: 12px; color: var(--text-muted);">${u.role === 'user' ? 'Matched by Name/Email' : '—'}</span>`;

      tr.innerHTML = `
        <td>
          <div style="display: flex; align-items: center; gap: 6px;">
            <span class="code-badge">${escapeHtml(u.username)}</span>
            ${isSelf ? '<span style="font-size: 10px; font-weight: 600; color: var(--primary);">(You)</span>' : ''}
          </div>
          <div style="font-weight: 600; font-size: 13px; color: var(--text-main); margin-top: 2px;">${escapeHtml(u.full_name || u.username)}</div>
          ${u.email ? `<div style="font-size: 11.5px; color: var(--text-secondary);">${escapeHtml(u.email)}</div>` : ''}
        </td>
        <td>
          <span class="role-badge ${escapeHtml(u.role)}">${escapeHtml(formatRoleLabel(u.role))}</span>
          <div style="font-size: 11px; color: var(--text-secondary); margin-top: 3px;">${roleDesc}</div>
        </td>
        <td>${linkedEmpHtml}</td>
        <td>${visibleAssetsHtml}</td>
        <td style="text-align: center;">
          <span class="badge-status ${u.is_active ? 'available' : 'retired'}">
            <span class="dot"></span> ${u.is_active ? 'Active' : 'Disabled'}
          </span>
        </td>
        <td style="text-align: right; white-space: nowrap;">
          <div class="table-action-group">
            <button type="button" class="btn btn-secondary btn-sm" data-user-id="${Number(u.id)}" data-username="${escapeHtml(u.username)}" onclick="sendUserResetLink(Number(this.dataset.userId), this.dataset.username)" title="Email or copy single-use password reset link">Reset Link</button>
            <button type="button" class="btn btn-secondary btn-sm" onclick="openUserFormModal(${u.id})">Edit</button>
            ${!isSelf ? `
              <button type="button" class="btn btn-danger btn-sm action-delete-btn" data-id="${u.id}" data-username="${escapeHtml(u.username)}" onclick="deleteUserAccount(Number(this.dataset.id), this.dataset.username)" title="Delete user">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="width: 12px; height: 12px;"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"></path></svg>
              </button>
            ` : ''}
          </div>
        </td>
      `;
      usersFrag.appendChild(tr);
    }
    tbody.appendChild(usersFrag);
  } catch (err) {
    toast('Failed to load users: ' + err.message, 'error');
  }
}

async function sendUserResetLink(userId, username) {
  try {
    const res = await api(`/api/users/${userId}/send-reset-link`, { method: 'POST' });
    if (res && res.email_status === 'queued') {
      toast(res.message || `Password reset link emailed to ${res.email_to}`, 'success');
    } else if (res && res.reset_url) {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(res.reset_url).catch(() => {});
      }
      prompt(`Copy password reset link for ${username} (valid 24h):`, res.reset_url);
      toast(res.message || 'Password reset link generated!', 'info');
    }
  } catch (err) {
    toast('Could not generate reset link: ' + err.message, 'error');
  }
}

function populateUserEmployeeDropdown() {
  const sel = $('user_employee_id');
  if (!sel) return;
  const curVal = sel.value;
  sel.innerHTML = '<option value="">-- No Employee Link (Match by Email/Name) --</option>';
  for (const emp of userModalEmployeesCache) {
    const opt = document.createElement('option');
    opt.value = String(emp.id);
    const meta = [emp.employee_code, emp.department, emp.email].filter(Boolean).join(' • ');
    opt.textContent = meta ? `${emp.name} (${meta})` : emp.name;
    sel.appendChild(opt);
  }
  if (curVal) sel.value = curVal;
}

function onUserEmployeeLinkChange(empIdStr) {
  const emp = userModalEmployeesCache.find(e => String(e.id) === String(empIdStr));
  if (!emp) return;
  if ($('user_full_name') && !$('user_full_name').value.trim()) {
    $('user_full_name').value = emp.name || '';
  }
  if ($('user_email') && !$('user_email').value.trim() && emp.email) {
    $('user_email').value = emp.email;
  }
  if ($('user_username') && !$('user_username').value.trim()) {
    const suggested = (emp.email && emp.email.includes('@'))
      ? emp.email.split('@')[0]
      : (emp.name || '').toLowerCase().replace(/[^a-z0-9]+/g, '.').replace(/^\.+|\.+$/g, '');
    $('user_username').value = suggested;
  }
}

function onUserRoleSelectChange(role) {
  const hint = $('userRoleHintBanner');
  if (!hint) return;
  if (role === 'super_admin') {
    hint.innerHTML = '<strong>Super Admin Access:</strong> Full permissions across the entire platform including deleting assets, bills, audit logs, employees, and managing users &amp; roles.';
    hint.style.background = '#FEF3C7';
    hint.style.borderColor = '#FDE68A';
    hint.style.color = '#92400E';
  } else if (role === 'admin') {
    hint.innerHTML = '<strong>Admin Access:</strong> Can view all assets/employees/logs and add, edit, assign, deassign, or deprecate assets. Cannot delete any record or manage users.';
    hint.style.background = '#EFF6FF';
    hint.style.borderColor = '#BFDBFE';
    hint.style.color = '#1E40AF';
  } else {
    hint.innerHTML = '<strong>User Access:</strong> Can sign in and view only assets assigned to their linked employee profile, name, or email. Cannot edit, assign, or delete anything.';
    hint.style.background = '#F8FAFC';
    hint.style.borderColor = '#E2E8F0';
    hint.style.color = '#334155';
  }
}

async function openUserFormModal(userId = null) {
  if (!isSuperAdmin()) return;
  if (userModalEmployeesCache.length === 0) {
    await loadUsers();
  } else {
    populateUserEmployeeDropdown();
  }

  const form = $('userAccountForm');
  if (form) form.reset();
  if ($('user_form_id')) $('user_form_id').value = userId ? String(userId) : '';

  const u = userId ? allUsersCache.find(x => x.id === userId) : null;
  if (u) {
    if ($('userFormModalTitle')) $('userFormModalTitle').textContent = `Edit User: ${u.username}`;
    if ($('btnSaveUser')) $('btnSaveUser').textContent = 'Save Changes';
    if ($('userPasswordLabel')) $('userPasswordLabel').textContent = 'New Password (Leave blank to keep)';
    if ($('user_password')) {
      $('user_password').required = false;
      $('user_password').placeholder = 'Leave blank to keep existing';
    }
    if ($('user_employee_id')) $('user_employee_id').value = u.employee_id ? String(u.employee_id) : '';
    if ($('user_username')) $('user_username').value = u.username || '';
    if ($('user_role')) $('user_role').value = u.role || 'user';
    if ($('user_full_name')) $('user_full_name').value = u.full_name || '';
    if ($('user_email')) $('user_email').value = u.email || '';
    if ($('user_is_active')) $('user_is_active').value = u.is_active ? '1' : '0';
    onUserRoleSelectChange(u.role || 'user');
  } else {
    if ($('userFormModalTitle')) $('userFormModalTitle').textContent = 'Create User Account';
    if ($('btnSaveUser')) $('btnSaveUser').textContent = 'Create User';
    if ($('userPasswordLabel')) $('userPasswordLabel').textContent = 'Password *';
    if ($('user_password')) {
      $('user_password').required = true;
      $('user_password').placeholder = 'Minimum 4 characters';
    }
    if ($('user_role')) $('user_role').value = 'user';
    if ($('user_is_active')) $('user_is_active').value = '1';
    onUserRoleSelectChange('user');
  }

  if ($('userFormModal')) $('userFormModal').classList.add('active');
}

function closeUserFormModal() {
  if ($('userFormModal')) $('userFormModal').classList.remove('active');
}

async function saveUserForm(e) {
  if (e) e.preventDefault();
  const userId = $('user_form_id') ? $('user_form_id').value.trim() : '';
  const payload = {
    username: $('user_username').value.trim(),
    role: $('user_role').value,
    full_name: $('user_full_name').value.trim(),
    email: $('user_email').value.trim(),
    employee_id: $('user_employee_id').value ? Number($('user_employee_id').value) : null,
    is_active: $('user_is_active').value === '1',
  };
  const pwd = $('user_password') ? $('user_password').value.trim() : '';
  if (pwd) payload.password = pwd;

  const btn = $('btnSaveUser');
  if (btn) btn.disabled = true;
  try {
    const res = await api(userId ? `/api/users/${userId}` : '/api/users', {
      method: userId ? 'PUT' : 'POST',
      body: JSON.stringify(payload),
    });
    toast(res.message || 'User saved successfully', 'success');
    closeUserFormModal();
    await loadUsers();
  } catch (err) {
    toast(err.message || 'Failed to save user', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

// =============================================================================
// ACCOUNT SECURITY, PASSWORD CHANGE & TOTP 2FA MODAL
// =============================================================================

async function openAccountSecurityModal() {
  if ($('changePasswordForm')) $('changePasswordForm').reset();
  if ($('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'none';
  if ($('mfaVerifyCode')) $('mfaVerifyCode').value = '';
  if ($('mfaVerifyPassword')) $('mfaVerifyPassword').value = '';
  if ($('mfaDisablePassword')) $('mfaDisablePassword').value = '';
  if ($('mfaDisableCode')) $('mfaDisableCode').value = '';
  if ($('accountSecurityModal')) $('accountSecurityModal').classList.add('active');
  await refreshMfaUiState();
}

function closeAccountSecurityModal() {
  if ($('accountSecurityModal')) $('accountSecurityModal').classList.remove('active');
}

async function refreshMfaUiState() {
  try {
    const res = await api('/api/auth/mfa/status');
    const enabled = Boolean(res && res.mfa_enabled);
    if ($('mfaStatusBadge')) {
      $('mfaStatusBadge').className = `badge-status ${enabled ? 'available' : 'retired'}`;
      $('mfaStatusBadge').innerHTML = `<span class="dot"></span> ${enabled ? 'Enabled' : 'Disabled'}`;
    }
    if ($('mfaSetupActionBox')) $('mfaSetupActionBox').style.display = enabled ? 'none' : 'block';
    if ($('mfaDisableBox')) $('mfaDisableBox').style.display = enabled ? 'block' : 'none';
    if (enabled && $('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'none';
  } catch (e) {}
}

async function submitChangePasswordForm(event) {
  if (event) event.preventDefault();
  const current_password = $('sec_current_password') ? $('sec_current_password').value : '';
  const new_password = $('sec_new_password') ? $('sec_new_password').value : '';
  const btn = $('btnSaveOwnPassword');
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password })
    });
    toast(res.message || 'Password updated successfully', 'success');
    if ($('changePasswordForm')) $('changePasswordForm').reset();
  } catch (err) {
    toast(err.message || 'Password update failed', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function triggerLogoutAllDevices() {
  if (!confirm('Sign out all active browser sessions on every device including this one?')) return;
  try {
    const res = await api('/api/auth/logout-all', { method: 'POST', body: JSON.stringify({}) });
    toast(res.message || 'All sessions invalidated', 'info');
    window.location.href = res.redirect || '/login';
  } catch (err) {}
}

async function startMfaSetup() {
  try {
    const res = await api('/api/auth/mfa/setup', { method: 'POST', body: JSON.stringify({}) });
    if ($('mfaSecretText')) $('mfaSecretText').textContent = res.secret || '';
    if ($('mfaQrImg') && res.qr_data_uri) $('mfaQrImg').src = res.qr_data_uri;
    if ($('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'block';
    toast('Scan QR code with your Authenticator app and enter the 6-digit code', 'info');
  } catch (err) {}
}

async function confirmEnableMfa() {
  const code = $('mfaVerifyCode') ? $('mfaVerifyCode').value.trim() : '';
  const password = $('mfaVerifyPassword') ? $('mfaVerifyPassword').value : '';
  if (!code || !password) {
    toast('Enter both 6-digit code and current password', 'error');
    return;
  }
  try {
    const res = await api('/api/auth/mfa/enable', {
      method: 'POST',
      body: JSON.stringify({ code, password })
    });
    toast(res.message || 'Two-Factor Authentication enabled!', 'success');
    await refreshMfaUiState();
  } catch (err) {}
}

async function submitDisableMfa() {
  const password = $('mfaDisablePassword') ? $('mfaDisablePassword').value : '';
  const code = $('mfaDisableCode') ? $('mfaDisableCode').value.trim() : '';
  if (!password || !code) {
    toast('Enter current password and 6-digit code to disable 2FA', 'error');
    return;
  }
  try {
    const res = await api('/api/auth/mfa/disable', {
      method: 'POST',
      body: JSON.stringify({ password, code })
    });
    toast(res.message || 'Two-Factor Authentication disabled', 'info');
    await refreshMfaUiState();
  } catch (err) {}
}

async function deleteUserAccount(userId, username) {
  if (!isSuperAdmin()) return;
  if (!confirm(`Delete user account "${username}"? This cannot be undone.`)) return;
  try {
    const res = await api(`/api/users/${userId}`, { method: 'DELETE' });
    toast(res.message || `User "${username}" deleted`, 'info');
    await loadUsers();
  } catch (err) {
    toast(err.message || 'Delete failed', 'error');
  }
}

// =============================================================================
// SUPER ADMIN EXCEL ASSET IMPORT (CATEGORY-WISE & AUTO-CATEGORIZE)
// =============================================================================

let currentAssetImportMode = 'auto';

function openAssetImportModal() {
  if (!isSuperAdmin()) {
    toast('Super Admin access required to bulk upload Excel assets', 'error');
    return;
  }
  const form = $('assetImportForm');
  if (form) form.reset();
  if ($('assetImportFileLabel')) {
    $('assetImportFileLabel').textContent = 'Click to select Excel (.xlsx) or CSV file';
  }
  if ($('assetImportProgressBox')) {
    $('assetImportProgressBox').style.display = 'none';
    $('assetImportProgressBox').innerHTML = '';
  }
  if ($('assetImportResultBanner')) {
    $('assetImportResultBanner').style.display = 'none';
    $('assetImportResultBanner').textContent = '';
  }
  if ($('assetImportCategoryBreakdown')) {
    $('assetImportCategoryBreakdown').style.display = 'none';
    $('assetImportCategoryBreakdown').innerHTML = '';
  }
  if ($('assetImportExistingBox')) {
    $('assetImportExistingBox').style.display = 'none';
  }
  if ($('assetImportExistingBody')) {
    $('assetImportExistingBody').innerHTML = '';
  }

  if (currentType && currentType !== 'All' && $('assetImportCategory')) {
    $('assetImportCategory').value = currentType;
    setAssetImportMode('category');
  } else {
    setAssetImportMode('auto');
  }

  if ($('assetImportModal')) $('assetImportModal').classList.add('active');
}

function closeAssetImportModal() {
  if ($('assetImportModal')) $('assetImportModal').classList.remove('active');
}

function setAssetImportMode(mode) {
  currentAssetImportMode = mode === 'category' ? 'category' : 'auto';
  if ($('btnImportModeAuto')) $('btnImportModeAuto').classList.toggle('active', currentAssetImportMode === 'auto');
  if ($('btnImportModeCategory')) $('btnImportModeCategory').classList.toggle('active', currentAssetImportMode === 'category');
  if ($('assetImportCategoryGroup')) {
    $('assetImportCategoryGroup').style.display = currentAssetImportMode === 'category' ? 'block' : 'none';
  }
}

function onAssetImportFileSelected(event) {
  const file = event && event.target && event.target.files ? event.target.files[0] : null;
  if ($('assetImportFileLabel')) {
    $('assetImportFileLabel').textContent = file
      ? `Selected: ${file.name} (${Math.max(1, Math.round(file.size / 1024))} KB)`
      : 'Click to select Excel (.xlsx) or CSV file';
  }
}

function downloadAssetImportTemplate() {
  if (!isSuperAdmin()) return;
  const cat = $('assetImportCategory') ? $('assetImportCategory').value : 'Laptop';
  const url = `/api/assets/import/template.xlsx?mode=${encodeURIComponent(currentAssetImportMode)}&category=${encodeURIComponent(cat)}`;
  window.location.href = url;
}

function formatTransferBytes(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function renderImportProgressBox(boxId, state) {
  const box = $(boxId);
  if (!box) return;
  const overallPct = Math.max(0, Math.min(100, Math.round(Number(state.overallPct || 0))));
  const uploadPct = Math.max(0, Math.min(100, Math.round(Number(state.uploadPct || 0))));
  const processed = Number(state.processedRows || 0);
  const total = Number(state.totalRows || 0);
  const rowPct = total > 0 ? Math.max(0, Math.min(100, Math.round(Number(state.rowPct || 0)))) : 0;
  const affected = Number(state.affectedRows || 0);
  const added = Number(state.added || 0);
  const updated = Number(state.updated || 0);
  const skipped = Number(state.skipped || 0);
  const done = Boolean(state.done);
  const hasBytes = Number(state.bytesTotal || 0) > 0;
  const barColor = done ? '#059669' : '#2563EB';
  const badgeBg = done ? 'rgba(5,150,105,0.12)' : 'rgba(37,99,235,0.12)';
  const badgeColor = done ? '#065F46' : '#1D4ED8';

  box.style.display = 'block';
  box.innerHTML = `
    <div style="border: 1px solid ${done ? '#A7F3D0' : '#BFDBFE'}; background: ${done ? '#ECFDF5' : '#EFF6FF'}; border-radius: 8px; padding: 11px 13px;">
      <div style="display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 7px;">
        <span style="font-size: 12.5px; font-weight: 700; color: ${done ? '#065F46' : '#1E3A8A'};">${escapeHtml(state.phaseLabel || 'Uploading...')}</span>
        <span style="font-size: 12px; font-weight: 700; padding: 2px 9px; border-radius: 999px; background: ${badgeBg}; color: ${badgeColor};">${overallPct}%</span>
      </div>
      <div style="width: 100%; height: 8px; background: rgba(15,23,42,0.08); border-radius: 999px; overflow: hidden;">
        <div style="width: ${overallPct}%; height: 100%; background: ${barColor}; transition: width 0.18s ease;"></div>
      </div>
      <div style="display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; margin-top: 8px; font-size: 11.5px; color: #334155;">
        <span>
          <strong>Data Uploaded:</strong> ${uploadPct}%${hasBytes ? ` (${formatTransferBytes(state.bytesLoaded)} / ${formatTransferBytes(state.bytesTotal)})` : ''}
          ${total > 0 ? ` &bull; <strong>Rows:</strong> ${processed}/${total} (${rowPct}%)` : ''}
        </span>
        <span>
          <strong>Rows Affected:</strong> <span style="font-weight: 700; color: ${done ? '#065F46' : '#1D4ED8'};">${affected}</span>
          <span style="color: #64748B;"> (${added} added, ${updated} updated, ${skipped} skipped)</span>
        </span>
      </div>
    </div>
  `;
}

function uploadWithLiveProgress(url, formData, { onUploadProgress, onServerProgress } = {}) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open('POST', url, true);
    xhr.setRequestHeader('X-Web-UI', '1');
    xhr.setRequestHeader('X-CSRF-Token', getCsrfToken());
    xhr.setRequestHeader('Accept', 'application/x-ndjson, application/json');

    let processedLen = 0;
    let lineBuf = '';
    let finalPayload = null;

    function consumeChunk(isFinal = false) {
      const text = xhr.responseText || '';
      if (text.length > processedLen) {
        lineBuf += text.slice(processedLen);
        processedLen = text.length;
      }
      const lines = lineBuf.split('\n');
      lineBuf = isFinal ? '' : lines.pop();
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line) continue;
        let evt = null;
        try {
          evt = JSON.parse(line);
        } catch (e) {
          continue;
        }
        if (evt && evt.type === 'progress') {
          if (typeof onServerProgress === 'function') onServerProgress(evt);
        } else if (evt && evt.type === 'complete') {
          finalPayload = evt;
        } else if (evt && evt.type === 'error') {
          finalPayload = { ok: false, error: evt.error || 'Import error' };
        } else if (evt && (evt.ok !== undefined || evt.error !== undefined)) {
          finalPayload = evt;
        }
      }
    }

    if (xhr.upload && typeof onUploadProgress === 'function') {
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable && e.total > 0) {
          const pct = Math.round((e.loaded / e.total) * 100);
          onUploadProgress(pct, e.loaded, e.total);
        }
      };
    }

    xhr.onprogress = () => consumeChunk(false);

    xhr.onload = () => {
      consumeChunk(true);
      if (!finalPayload && xhr.responseText) {
        try {
          finalPayload = JSON.parse(xhr.responseText);
        } catch (e) {}
      }
      if (xhr.status >= 200 && xhr.status < 300 && finalPayload && finalPayload.ok) {
        resolve(finalPayload);
      } else {
        const errMsg = (finalPayload && finalPayload.error) ? finalPayload.error : `HTTP ${xhr.status}`;
        reject(new Error(errMsg));
      }
    };

    xhr.onerror = () => reject(new Error('Network error while uploading file'));
    xhr.onabort = () => reject(new Error('Upload cancelled'));
    xhr.send(formData);
  });
}

async function submitAssetExcelImport(event) {
  if (event) event.preventDefault();
  if (!isSuperAdmin()) return;

  const fileInput = $('assetExcelFileInput');
  const file = fileInput && fileInput.files ? fileInput.files[0] : null;
  if (!file) {
    toast('Please choose an Excel (.xlsx) or CSV file first', 'error');
    return;
  }

  const banner = $('assetImportResultBanner');
  const breakdown = $('assetImportCategoryBreakdown');
  const existingBox = $('assetImportExistingBox');
  const existingBody = $('assetImportExistingBody');
  const btn = $('btnSubmitAssetImport');
  if (banner) {
    banner.style.display = 'none';
    banner.textContent = '';
  }
  if (breakdown) breakdown.style.display = 'none';
  if (existingBox) existingBox.style.display = 'none';
  if (existingBody) existingBody.innerHTML = '';
  if (btn) btn.disabled = true;

  let uploadPct = 0;
  let bytesLoaded = 0;
  let bytesTotal = file.size || 0;
  renderImportProgressBox('assetImportProgressBox', {
    phaseLabel: `Uploading "${file.name}"...`,
    uploadPct: 0,
    bytesLoaded: 0,
    bytesTotal,
    processedRows: 0,
    totalRows: 0,
    rowPct: 0,
    affectedRows: 0,
    added: 0,
    updated: 0,
    skipped: 0,
    overallPct: 0,
    done: false,
  });

  try {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('upload_mode', currentAssetImportMode);
    fd.append('stream', '1');
    if (currentAssetImportMode === 'category' && $('assetImportCategory')) {
      fd.append('target_category', $('assetImportCategory').value);
    }
    if ($('assetImportDuplicateMode')) {
      fd.append('duplicate_mode', $('assetImportDuplicateMode').value);
    }
    if ($('assetImportSortOrder')) {
      fd.append('sort_order', $('assetImportSortOrder').value);
    }

    const data = await uploadWithLiveProgress('/api/assets/import/upload', fd, {
      onUploadProgress: (pct, loaded, total) => {
        uploadPct = pct;
        bytesLoaded = loaded;
        bytesTotal = total || bytesTotal;
        renderImportProgressBox('assetImportProgressBox', {
          phaseLabel: uploadPct < 100 ? `Uploading "${file.name}" (${uploadPct}%)...` : 'Parsing & importing rows...',
          uploadPct,
          bytesLoaded,
          bytesTotal,
          processedRows: 0,
          totalRows: 0,
          rowPct: 0,
          affectedRows: 0,
          added: 0,
          updated: 0,
          skipped: 0,
          overallPct: Math.round(uploadPct * 0.25),
          done: false,
        });
      },
      onServerProgress: (evt) => {
        const rowPct = Number(evt.percent || 0);
        renderImportProgressBox('assetImportProgressBox', {
          phaseLabel: evt.total_rows ? `Importing assets (${evt.processed_rows}/${evt.total_rows} rows)...` : 'Parsing spreadsheet...',
          uploadPct: 100,
          bytesLoaded: bytesTotal,
          bytesTotal,
          processedRows: Number(evt.processed_rows || 0),
          totalRows: Number(evt.total_rows || 0),
          rowPct,
          affectedRows: Number(evt.affected_rows || 0),
          added: Number(evt.added || 0),
          updated: Number(evt.updated || 0),
          skipped: Number(evt.skipped || 0),
          overallPct: Math.min(99, 25 + Math.round(rowPct * 0.75)),
          done: false,
        });
      }
    });

    const affectedCount = Number(data.affected_rows ?? ((data.added || 0) + (data.updated || 0)));
    renderImportProgressBox('assetImportProgressBox', {
      phaseLabel: 'Upload & import complete',
      uploadPct: 100,
      bytesLoaded: bytesTotal,
      bytesTotal,
      processedRows: Number(data.processed_rows ?? data.total_processed ?? 0),
      totalRows: Number(data.total_rows ?? data.total_processed ?? 0),
      rowPct: 100,
      affectedRows: affectedCount,
      added: Number(data.added || 0),
      updated: Number(data.updated || 0),
      skipped: Number(data.skipped || 0),
      overallPct: 100,
      done: true,
    });

    const existingList = data.existing_assets || [];
    if (banner) {
      banner.style.display = 'block';
      if (data.added === 0 && data.updated === 0 && existingList.length > 0) {
        banner.className = 'bill-status-banner warning';
      } else {
        banner.className = 'bill-status-banner success';
      }
      banner.textContent = `${data.message} (Source: ${data.source})`;
    }

    const counts = data.category_counts || {};
    if (breakdown && Object.keys(counts).length > 0) {
      breakdown.innerHTML = Object.entries(counts)
        .map(([cat, cnt]) => `<span class="code-badge">${escapeHtml(cat)}: ${cnt}</span>`)
        .join('');
      breakdown.style.display = 'flex';
    }

    if (existingBox && existingBody && existingList.length > 0) {
      if ($('assetImportExistingTitle')) {
        $('assetImportExistingTitle').textContent = `${existingList.length} Uploaded Asset${existingList.length === 1 ? '' : 's'} Already Exist — Existing Records Were Not Modified`;
      }
      existingBody.innerHTML = existingList.map(ex => `
        <tr>
          <td>#${ex.row_number}</td>
          <td><span class="code-badge">${escapeHtml(ex.serial_number)}</span></td>
          <td>
            <div style="font-weight: 600;">Asset #${ex.existing_id} &bull; ${escapeHtml(ex.device_label)}</div>
            <div style="font-size: 10.5px; color: var(--text-secondary);">${escapeHtml(ex.asset_type)} &bull; Matched by ${escapeHtml(ex.matched_by)}</div>
          </td>
          <td>
            <div>${escapeHtml(ex.status)}</div>
            <div style="font-size: 10.5px; color: var(--text-secondary);">${escapeHtml(ex.assigned_to)}</div>
          </td>
          <td><span style="color: #92400E; font-weight: 600;">Already Exists (Not Modified)</span></td>
        </tr>
      `).join('');
      existingBox.style.display = 'block';
    }

    const toastType = (data.added === 0 && existingList.length > 0) ? 'warning' : 'success';
    toast(data.message || `Excel processed (${affectedCount} rows affected)!`, toastType);
    await Promise.all([loadStats(), loadAssets(), loadRecentAssets()]);
  } catch (err) {
    if ($('assetImportProgressBox')) $('assetImportProgressBox').style.display = 'none';
    if (banner) {
      banner.style.display = 'block';
      banner.className = 'bill-status-banner error';
      banner.textContent = 'Import failed: ' + err.message;
    }
    toast('Excel import failed: ' + err.message, 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

// =============================================================================
// ACCOUNT SECURITY, PASSWORD CHANGE & TOTP 2FA MODAL
// =============================================================================

async function openAccountSecurityModal() {
  if ($('changePasswordForm')) $('changePasswordForm').reset();
  if ($('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'none';
  if ($('mfaVerifyCode')) $('mfaVerifyCode').value = '';
  if ($('mfaVerifyPassword')) $('mfaVerifyPassword').value = '';
  if ($('mfaDisablePassword')) $('mfaDisablePassword').value = '';
  if ($('mfaDisableCode')) $('mfaDisableCode').value = '';
  if ($('accountSecurityModal')) $('accountSecurityModal').classList.add('active');
  await refreshMfaUiState();
}

function closeAccountSecurityModal() {
  if ($('accountSecurityModal')) $('accountSecurityModal').classList.remove('active');
}

async function refreshMfaUiState() {
  try {
    const res = await api('/api/auth/mfa/status');
    const enabled = Boolean(res && res.mfa_enabled);
    if ($('mfaStatusBadge')) {
      $('mfaStatusBadge').className = `badge-status ${enabled ? 'available' : 'retired'}`;
      $('mfaStatusBadge').innerHTML = `<span class="dot"></span> ${enabled ? 'Enabled' : 'Disabled'}`;
    }
    if ($('mfaSetupActionBox')) $('mfaSetupActionBox').style.display = enabled ? 'none' : 'block';
    if ($('mfaDisableBox')) $('mfaDisableBox').style.display = enabled ? 'block' : 'none';
    if (enabled && $('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'none';
  } catch (e) {}
}

async function submitChangePasswordForm(event) {
  if (event) event.preventDefault();
  const current_password = $('sec_current_password') ? $('sec_current_password').value : '';
  const new_password = $('sec_new_password') ? $('sec_new_password').value : '';
  const btn = $('btnSaveOwnPassword');
  if (btn) btn.disabled = true;
  try {
    const res = await api('/api/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password, new_password })
    });
    toast(res.message || 'Password updated successfully', 'success');
    if ($('changePasswordForm')) $('changePasswordForm').reset();
  } catch (err) {
    toast(err.message || 'Password update failed', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function triggerLogoutAllDevices() {
  if (!confirm('Sign out all active browser sessions on every device including this one?')) return;
  try {
    const res = await api('/api/auth/logout-all', { method: 'POST', body: JSON.stringify({}) });
    toast(res.message || 'All sessions invalidated', 'info');
    window.location.href = res.redirect || '/login';
  } catch (err) {}
}

async function startMfaSetup() {
  try {
    const res = await api('/api/auth/mfa/setup', { method: 'POST', body: JSON.stringify({}) });
    if ($('mfaSecretText')) $('mfaSecretText').textContent = res.secret || '';
    if ($('mfaQrImg') && res.qr_data_uri) $('mfaQrImg').src = res.qr_data_uri;
    if ($('mfaSetupQrBox')) $('mfaSetupQrBox').style.display = 'block';
    toast('Scan QR code with your Authenticator app and enter the 6-digit code', 'info');
  } catch (err) {}
}

async function confirmEnableMfa() {
  const code = $('mfaVerifyCode') ? $('mfaVerifyCode').value.trim() : '';
  const password = $('mfaVerifyPassword') ? $('mfaVerifyPassword').value : '';
  if (!code || !password) {
    toast('Enter both 6-digit code and current password', 'error');
    return;
  }
  try {
    const res = await api('/api/auth/mfa/enable', {
      method: 'POST',
      body: JSON.stringify({ code, password })
    });
    toast(res.message || 'Two-Factor Authentication enabled!', 'success');
    await refreshMfaUiState();
  } catch (err) {}
}

async function submitDisableMfa() {
  const password = $('mfaDisablePassword') ? $('mfaDisablePassword').value : '';
  const code = $('mfaDisableCode') ? $('mfaDisableCode').value.trim() : '';
  if (!password || !code) {
    toast('Enter current password and 6-digit code to disable 2FA', 'error');
    return;
  }
  try {
    const res = await api('/api/auth/mfa/disable', {
      method: 'POST',
      body: JSON.stringify({ password, code })
    });
    toast(res.message || 'Two-Factor Authentication disabled', 'info');
    await refreshMfaUiState();
  } catch (err) {}
}

// ==========================================
// RE-ENROLLMENT CONFIGURATION CHANGE ALERTS
// ==========================================
let activeConfigAlertsCache = [];

async function loadConfigAlerts() {
  if (!isAdminOrAbove()) return;
  try {
    const res = await api('/api/alerts/config');
    activeConfigAlertsCache = Array.isArray(res.alerts) ? res.alerts : [];
    renderConfigAlertBanners();
  } catch (err) {}
}

function renderConfigAlertBanners() {
  const targets = [$('configAlertBannerDashboard'), $('configAlertBannerInventory')].filter(Boolean);
  if (targets.length === 0) return;

  if (!isAdminOrAbove() || !activeConfigAlertsCache.length) {
    targets.forEach(el => {
      el.style.display = 'none';
      el.innerHTML = '';
    });
    return;
  }

  const count = activeConfigAlertsCache.length;
  const rowsHtml = activeConfigAlertsCache.slice(0, 5).map(a => {
    const changes = Array.isArray(a.changes) ? a.changes : [];
    const changeChips = changes.map(c => {
      const lbl = escapeHtml(c.label || c.field || '');
      const oldV = escapeHtml(c.old || 'empty');
      const newV = escapeHtml(c.new || 'empty');
      return `<span style="display:inline-flex; align-items:center; gap:4px; font-size:11.5px; padding:2px 8px; border-radius:999px; background:#fff; border:1px solid #FDE68A; color:#78350F;"><strong>${lbl}:</strong> <span style="text-decoration:line-through; color:#9CA3AF;">${oldV}</span> &rarr; <span style="color:#B45309; font-weight:600;">${newV}</span></span>`;
    }).join(' ');

    return `
      <div style="display:flex; flex-wrap:wrap; align-items:flex-start; justify-content:space-between; gap:10px; padding:10px 12px; background:rgba(255,255,255,0.85); border:1px solid #FCD34D; border-radius:8px; margin-top:8px;">
        <div style="min-width:0; flex:1 1 320px;">
          <div style="font-size:13px; font-weight:600; color:#78350F;">
            #${Number(a.asset_id)} &bull; ${escapeHtml(a.device_name || a.asset_serial || 'Enrolled Device')}
            ${a.asset_serial ? `<span style="font-weight:500; color:#92400E; font-size:12px;"> (S/N: <code>${escapeHtml(a.asset_serial)}</code>)</span>` : ''}
          </div>
          <div style="font-size:11.5px; color:#92400E; margin-top:2px;">
            Re-enrollment detected hardware/system configuration change only (status, assignment &amp; identity preserved) &bull; ${escapeHtml(typeof formatLogTimestamp === 'function' ? formatLogTimestamp(a.created_at) : (a.created_at || ''))}
          </div>
          ${changeChips ? `<div style="display:flex; flex-wrap:wrap; gap:6px; margin-top:6px;">${changeChips}</div>` : ''}
        </div>
        <div style="display:flex; align-items:center; gap:6px; flex-shrink:0;">
          <button type="button" class="btn btn-secondary btn-sm" onclick="openDeviceHistoryModal(${Number(a.asset_id)})">View History</button>
          <button type="button" class="btn btn-secondary btn-sm" onclick="dismissConfigAlert(${Number(a.id)})">Dismiss</button>
        </div>
      </div>
    `;
  }).join('');

  const extraCount = count > 5 ? `<div style="font-size:12px; color:#92400E; margin-top:8px;">+${count - 5} more configuration change alerts in Audit Logs.</div>` : '';

  const html = `
    <div style="background:linear-gradient(135deg, #FFFBEB 0%, #FEF3C7 100%); border:1px solid #F59E0B; border-left:4px solid #D97706; border-radius:10px; padding:14px 16px; box-shadow:0 2px 8px rgba(217,119,6,0.1);">
      <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px;">
        <div style="display:flex; align-items:center; gap:8px;">
          <span style="display:inline-flex; align-items:center; justify-content:center; width:24px; height:24px; border-radius:999px; background:#D97706; color:#fff; font-weight:700; font-size:13px;">!</span>
          <div>
            <div style="font-size:14px; font-weight:700; color:#78350F;">Device Configuration Change Alert (${count})</div>
            <div style="font-size:12px; color:#92400E;">Already-enrolled device(s) ran enrollment again; only changed hardware/system specs were updated.</div>
          </div>
        </div>
        <button type="button" class="btn btn-secondary btn-sm" onclick="dismissAllConfigAlerts()">Dismiss All</button>
      </div>
      ${rowsHtml}
      ${extraCount}
    </div>
  `;

  targets.forEach(el => {
    el.innerHTML = html;
    el.style.display = 'block';
  });
}

async function dismissConfigAlert(alertId) {
  try {
    await api(`/api/alerts/config/${Number(alertId)}/dismiss`, { method: 'POST' });
    activeConfigAlertsCache = activeConfigAlertsCache.filter(a => Number(a.id) !== Number(alertId));
    renderConfigAlertBanners();
  } catch (err) {}
}

async function dismissAllConfigAlerts() {
  try {
    await api('/api/alerts/config/dismiss-all', { method: 'POST' });
    activeConfigAlertsCache = [];
    renderConfigAlertBanners();
  } catch (err) {}
}
