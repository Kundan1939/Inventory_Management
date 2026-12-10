/**
 * IT Asset Manager — Enterprise Pro Features
 * Handles: Dark Theme, Lifecycle Alert Bell, Pagination & Sorting, Bulk Operations,
 * Printable QR Labels, Digital Handover & PDF, Repairs & Maintenance,
 * Software Licenses, Employee Offboarding Clearance, and Backups & Alert Channels.
 */

let currentHandoverAssetId = null;
let currentOffboardEmpId = null;
let allLicensesCache = [];
let allRepairsCache = [];

// ==========================================
// 1. DARK / LIGHT THEME + INIT
// ==========================================
function applyThemeMode(theme) {
  const dark = theme === 'dark';
  document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  try { localStorage.setItem('itam_theme', dark ? 'dark' : 'light'); } catch (e) {}
  const icon = $('themeToggleIcon');
  if (icon) icon.textContent = dark ? '☀️' : '🌙';
}

function toggleDarkTheme() {
  const cur = document.documentElement.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  applyThemeMode(cur === 'dark' ? 'light' : 'dark');
}

function itamProInit() {
  try {
    const saved = localStorage.getItem('itam_theme');
    if (saved === 'dark') applyThemeMode('dark');
  } catch (e) {}
  renderSavedFiltersBar();
  itamProRefreshAlerts();
  document.addEventListener('click', (e) => {
    const wrap = $('topbarNotifWrap');
    const dd = $('topbarNotifDropdown');
    if (wrap && dd && dd.classList.contains('open') && !wrap.contains(e.target)) {
      dd.classList.remove('open');
    }
  });
}

// ==========================================
// 2. NOTIFICATION BELL & LIFECYCLE ALERTS
// ==========================================
function toggleTopbarNotifDropdown() {
  const dd = $('topbarNotifDropdown');
  if (!dd) return;
  const opening = !dd.classList.contains('open');
  dd.classList.toggle('open');
  if (opening) itamProRefreshAlerts();
}

async function itamProRefreshAlerts() {
  try {
    const data = await api('/api/alerts/overview');
    const badge = $('topbarNotifBadge');
    const body = $('topbarNotifBody');
    const total = Number(data.total_alerts || 0);
    if (badge) {
      badge.textContent = total > 99 ? '99+' : String(total);
      badge.style.display = total > 0 ? 'inline-flex' : 'none';
    }
    if (!body) return;

    const sections = [];
    const expSoon = data.expiring_warranties || [];
    const expired = data.expired_warranties || [];
    const eol = data.eol_assets || [];
    const stale = data.stale_agents || [];
    const cfgAlerts = data.config_alerts || [];
    const pendingReqs = data.pending_handover_requests || [];
    const pendingReqCount = Number(data.pending_handover_requests_count || 0);

    const hrBadge = $('sidebarHandoverBadge');
    if (hrBadge) {
      hrBadge.textContent = pendingReqCount > 99 ? '99+' : String(pendingReqCount);
      hrBadge.style.display = pendingReqCount > 0 ? 'inline-flex' : 'none';
    }

    if (pendingReqCount > 0 && isSuperAdmin()) {
      sections.push(`<div style="margin-bottom:8px; padding:6px 8px; background:#FFFBEB; border:1px solid #FDE68A; border-radius:6px;"><div style="font-weight:700; color:#B45309;"><a href="#handovers" onclick="switchView('handovers'); $('topbarNotifDropdown').classList.remove('open');" style="color:#B45309; text-decoration:none;">Employee Handover Requests Pending (${pendingReqCount}) &rarr;</a></div>${pendingReqs.slice(0, 3).map(r => `<div style="padding:2px 0; font-size:11.5px;">#${Number(r.asset_id)} ${escapeHtml(r.device_name || r.serial_number)} &bull; ${escapeHtml(r.requested_by_name)} &rarr; <strong>${escapeHtml(r.requested_status)}</strong></div>`).join('')}</div>`);
    }

    if (cfgAlerts.length) {
      sections.push(`<div style="margin-bottom:8px;"><div style="font-weight:700; color:#D97706;">Config Drift Alerts (${cfgAlerts.length})</div>${cfgAlerts.slice(0, 3).map(c => `<div style="padding:3px 0; border-bottom:1px dashed var(--border-color);">#${c.asset_id} ${escapeHtml(c.device_name || c.asset_serial)}</div>`).join('')}</div>`);
    }
    if (expSoon.length) {
      sections.push(`<div style="margin-bottom:8px;"><div style="font-weight:700; color:#D97706;">Warranties Expiring <= ${data.warranty_lead_days}d (${expSoon.length})</div>${expSoon.slice(0, 4).map(w => `<div style="padding:3px 0;">#${w.asset_id} ${escapeHtml(w.device_name)} <span class="code-badge">${escapeHtml(w.tier || '30d')}</span> (${w.days_remaining}d left)</div>`).join('')}</div>`);
    }
    if (expired.length) {
      sections.push(`<div style="margin-bottom:8px;"><div style="font-weight:700; color:#DC2626;">Expired Warranties (${expired.length})</div>${expired.slice(0, 3).map(w => `<div style="padding:3px 0;">#${w.asset_id} ${escapeHtml(w.device_name)} (${escapeHtml(w.warranty_expiry)})</div>`).join('')}</div>`);
    }
    if (eol.length) {
      sections.push(`<div style="margin-bottom:8px;"><div style="font-weight:700; color:#2563EB;">End-of-Life Refresh Due (${eol.length})</div>${eol.slice(0, 3).map(e => `<div style="padding:3px 0;">#${e.asset_id} ${escapeHtml(e.device_name)} (${Math.round(e.depreciation_percent)}% dep.)</div>`).join('')}</div>`);
    }
    if (stale.length) {
      sections.push(`<div style="margin-bottom:8px;"><div style="font-weight:700; color:#64748B;">Offline Agents >= ${data.stale_agent_days}d (${stale.length})</div>${stale.slice(0, 3).map(s => `<div style="padding:3px 0;">#${s.asset_id} ${escapeHtml(s.device_name)} (${s.days_ago}d ago)</div>`).join('')}</div>`);
    }
    if ((data.open_repairs_count || 0) > 0) {
      sections.push(`<div style="margin-bottom:4px;"><a href="#repairs" onclick="switchView('repairs'); $('topbarNotifDropdown').classList.remove('open');" style="color:var(--primary); font-weight:600; text-decoration:none;">Open Repair Tickets: ${data.open_repairs_count} &rarr;</a></div>`);
    }

    body.innerHTML = sections.length
      ? sections.join('')
      : '<div style="padding:12px 4px; text-align:center; color:var(--success-text);">All warranties, agents, and devices are healthy.</div>';

    renderPendingHandoverUserBanner(data.pending_handovers || []);
  } catch (err) {}
}

function renderPendingHandoverUserBanner(pendingList) {
  const banner = $('pendingHandoverUserBanner');
  if (!banner) return;
  if (isAdminOrAbove() || !pendingList || !pendingList.length) {
    banner.style.display = 'none';
    banner.innerHTML = '';
    return;
  }
  const rows = pendingList.slice(0, 3).map(p => `
    <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; padding:6px 10px; background:rgba(255,255,255,0.8); border-radius:6px; margin-top:6px;">
      <span style="font-size:12.5px; color:#1E3A8A;"><strong>#${Number(p.asset_id)} ${escapeHtml(p.device_name)}</strong> (<code>${escapeHtml(p.serial_number)}</code>)</span>
      <button type="button" class="btn btn-primary btn-sm" onclick="openHandoverModal(${Number(p.asset_id)})">Review &amp; Sign Off</button>
    </div>
  `).join('');
  banner.innerHTML = `
    <div style="background:#EFF6FF; border:1px solid #93C5FD; border-left:4px solid #2563EB; border-radius:10px; padding:12px 14px;">
      <div style="font-size:13.5px; font-weight:700; color:#1E3A8A;">Action Required: ${pendingList.length} Assigned Asset(s) Pending Handover Acceptance</div>
      ${rows}
    </div>
  `;
  banner.style.display = 'block';
}

async function dispatchAlertDigestNow() {
  try {
    const res = await api('/api/alerts/dispatch', { method: 'POST' });
    toast(res.message || 'Alert digest checked', 'success');
  } catch (err) {
    toast(err.message || 'Failed to dispatch alerts', 'error');
  }
}

// ==========================================
// 3. AGENT HEARTBEAT BADGE + SORT + PAGINATION
// ==========================================
function formatHeartbeatBadge(lastSeenIso) {
  if (!lastSeenIso) return '';
  try {
    const dt = new Date(lastSeenIso);
    if (isNaN(dt.getTime())) return '';
    const diffHrs = Math.floor((Date.now() - dt.getTime()) / 3600000);
    const diffDays = Math.floor(diffHrs / 24);
    let label = diffHrs < 1 ? 'Synced <1h' : (diffHrs < 24 ? `Synced ${diffHrs}h` : `Synced ${diffDays}d`);
    const stale = diffDays >= 30;
    const col = stale ? '#D97706' : '#059669';
    return `<div style="font-size:10px; color:${col}; font-weight:600; margin-top:2px;" title="Last Agent Heartbeat: ${escapeHtml(lastSeenIso)}">&#9679; ${label}</div>`;
  } catch (e) {
    return '';
  }
}

function toggleInventorySort(col) {
  if (currentInventorySortBy === col) {
    currentInventorySortDir = currentInventorySortDir === 'asc' ? 'desc' : 'asc';
  } else {
    currentInventorySortBy = col;
    currentInventorySortDir = 'asc';
  }
  currentInventoryPage = 1;
  document.querySelectorAll('[id^="sortInd-"]').forEach(el => { el.textContent = ''; });
  const ind = $(`sortInd-${col}`);
  if (ind) ind.textContent = currentInventorySortDir === 'asc' ? '▲' : '▼';
  const toggleBtn = $('btnInvSortToggle');
  if (toggleBtn) {
    if (col === 'id') {
      toggleBtn.textContent = currentInventorySortDir === 'asc' ? 'ID: Asc ▲' : 'ID: Desc ▼';
    } else {
      toggleBtn.textContent = `${col}: ${currentInventorySortDir === 'asc' ? 'Asc ▲' : 'Desc ▼'}`;
    }
  }
  loadAssets();
}

function renderInventoryPagination(data) {
  const info = $('inventoryPaginationInfo');
  const pageInd = $('inventoryPageIndicator');
  const prevBtn = $('btnInvPrevPage');
  const nextBtn = $('btnInvNextPage');
  const page = Number(data.page || 1);
  const totalPages = Number(data.total_pages || 1);
  const filteredTotal = Number(data.filtered_total ?? data.total ?? 0);
  if (info) info.textContent = `Page ${page} of ${totalPages} (${filteredTotal} matching assets)`;
  if (pageInd) pageInd.textContent = `Page ${page} / ${totalPages}`;
  if (prevBtn) prevBtn.disabled = page <= 1;
  if (nextBtn) nextBtn.disabled = page >= totalPages;
}

function goToInventoryPage(p) {
  if (p < 1) return;
  currentInventoryPage = p;
  loadAssets();
}

function changeInventoryPerPage(val) {
  currentInventoryPerPage = Math.max(10, Number(val) || 50);
  currentInventoryPage = 1;
  loadAssets();
}

// ==========================================
// 4. BULK SELECTION & ACTIONS
// ==========================================
function toggleAssetRowSelection(id, checked) {
  const numId = Number(id);
  if (checked) selectedAssetIds.add(numId);
  else selectedAssetIds.delete(numId);
  syncBulkActionBar();
}

function toggleSelectAllVisible(checked) {
  document.querySelectorAll('.asset-row-checkbox').forEach(cb => {
    const id = Number(cb.dataset.id);
    cb.checked = checked;
    if (checked) selectedAssetIds.add(id);
    else selectedAssetIds.delete(id);
  });
  syncBulkActionBar();
}

function clearBulkSelection() {
  selectedAssetIds.clear();
  if ($('bulkSelectAllCheckbox')) $('bulkSelectAllCheckbox').checked = false;
  document.querySelectorAll('.asset-row-checkbox').forEach(cb => { cb.checked = false; });
  syncBulkActionBar();
}

function syncBulkActionBar() {
  const bar = $('inventoryBulkBar');
  const cnt = $('bulkSelectedCount');
  if (cnt) cnt.textContent = String(selectedAssetIds.size);
  if (bar) bar.style.display = selectedAssetIds.size > 0 ? 'flex' : 'none';
}

async function applyBulkStatusAction() {
  const ids = Array.from(selectedAssetIds);
  const status = $('bulkStatusSelect') ? $('bulkStatusSelect').value : 'Available';
  if (!ids.length) return;
  try {
    const res = await api('/api/assets/bulk', {
      method: 'POST',
      body: JSON.stringify({ action: 'status', ids, status })
    });
    toast(res.message || 'Bulk status updated', 'success');
    clearBulkSelection();
    await Promise.all([loadStats(), loadAssets(), loadRecentAssets()]);
  } catch (err) {
    toast(err.message || 'Bulk status update failed', 'error');
  }
}

async function openBulkAssignPrompt() {
  const ids = Array.from(selectedAssetIds);
  if (!ids.length) return;
  const assignee = prompt(`Enter Employee Name or Email to assign ${ids.length} selected asset(s):`);
  if (!assignee || !assignee.trim()) return;
  try {
    const res = await api('/api/assets/bulk', {
      method: 'POST',
      body: JSON.stringify({ action: 'assign', ids, assigned_to: assignee.trim() })
    });
    toast(res.message || 'Bulk assignment completed', 'success');
    if (typeof showEmployeeInviteFeedback === 'function') showEmployeeInviteFeedback(res.employee_notification);
    clearBulkSelection();
    await Promise.all([loadStats(), loadAssets(), loadRecentAssets()]);
  } catch (err) {
    toast(err.message || 'Bulk assignment failed', 'error');
  }
}

async function executeBulkDelete() {
  const ids = Array.from(selectedAssetIds);
  if (!ids.length || !isSuperAdmin()) return;
  if (!confirm(`Permanently delete ${ids.length} selected asset(s)? Remaining device IDs will resequence automatically.`)) return;
  try {
    const res = await api('/api/assets/bulk', {
      method: 'POST',
      body: JSON.stringify({ action: 'delete', ids })
    });
    toast(res.message || 'Selected assets deleted', 'info');
    clearBulkSelection();
    await Promise.all([loadStats(), loadAssets(), loadRecentAssets(), itamProRefreshAlerts()]);
  } catch (err) {
    toast(err.message || 'Bulk delete failed', 'error');
  }
}

function exportSelectedExcel() {
  const ids = Array.from(selectedAssetIds);
  if (!ids.length) return;
  window.location.href = `/api/export.xlsx?ids=${encodeURIComponent(ids.join(','))}`;
}

// ==========================================
// 5. PRINTABLE QR ASSET LABELS
// ==========================================
async function openSingleQrLabel(assetId) {
  await openQrLabelsForIds([assetId]);
}

async function printSelectedQrLabels() {
  const ids = Array.from(selectedAssetIds);
  if (!ids.length) {
    toast('Select one or more devices first', 'error');
    return;
  }
  await openQrLabelsForIds(ids);
}

let currentQrLabelIds = [];

async function openQrLabelsForIds(ids) {
  currentQrLabelIds = (ids || []).map(Number).filter(x => x > 0);
  try {
    const res = await api('/api/assets/labels/print', {
      method: 'POST',
      body: JSON.stringify({ ids: currentQrLabelIds })
    });
    const labels = res.labels || [];
    const grid = $('qrLabelsGrid');
    const brandTitle = (window.APP_BRANDING && window.APP_BRANDING.app_name) ? window.APP_BRANDING.app_name : 'IT ASSET';
    if (grid) {
      grid.innerHTML = labels.map(l => `
        <div class="qr-label-card" style="flex-direction:column; align-items:stretch;">
          <div style="display:flex; align-items:center; gap:10px;">
            <div class="qr-label-svg">${l.qr_svg || ''}</div>
            <div style="min-width:0; flex:1;">
              <div style="font-size:10px; font-weight:700; color:#2563EB; text-transform:uppercase;">${escapeHtml(brandTitle)} #${Number(l.id)} &bull; ${escapeHtml(l.asset_type)}</div>
              <div style="font-size:12.5px; font-weight:700; word-break:break-all; margin:2px 0;">${escapeHtml(l.serial_number)}</div>
              <div style="font-size:11px; color:#334155;">${escapeHtml((l.manufacturer + ' ' + l.model).trim() || l.device_name)}</div>
              <div style="font-size:10px; color:#64748B; margin-top:2px;">Host: ${escapeHtml(l.device_name || '-')} &bull; ${escapeHtml(l.assigned_to || 'Unassigned')}</div>
            </div>
          </div>
          <div class="no-print" style="display:flex; justify-content:space-between; gap:6px; margin-top:8px; padding-top:6px; border-top:1px dashed #CBD5E1; font-size:11px;">
            <a href="${escapeHtml(l.detail_url || ('/asset/' + Number(l.id)))}" target="_blank" rel="noopener noreferrer" style="color:#2563EB; font-weight:600; text-decoration:none;">View Details</a>
            <div style="display:flex; gap:8px;">
              <a href="${escapeHtml(l.label_png_url || ('/api/assets/' + l.id + '/label.png'))}" style="color:#059669; font-weight:600; text-decoration:none;">PNG</a>
              <a href="${escapeHtml(l.label_pdf_url || ('/api/assets/' + l.id + '/label.pdf'))}" style="color:#1E3A8A; font-weight:600; text-decoration:none;">PDF</a>
            </div>
          </div>
        </div>
      `).join('');
    }
    if ($('qrLabelModal')) $('qrLabelModal').classList.add('active');
  } catch (err) {
    toast(err.message || 'Could not generate QR labels', 'error');
  }
}

async function downloadQrLabelsPdf() {
  if (!currentQrLabelIds.length) return;
  try {
    const resp = await fetch('/api/assets/labels/pdf', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Web-UI': '1',
        'X-CSRF-Token': getCsrfToken()
      },
      body: JSON.stringify({ ids: currentQrLabelIds })
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = currentQrLabelIds.length === 1 ? `Asset_Label_${currentQrLabelIds[0]}.pdf` : 'Asset_QR_Labels_Sheet.pdf';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) {
    toast(err.message || 'Failed to download QR label PDF', 'error');
  }
}

function closeQrLabelModal() {
  if ($('qrLabelModal')) $('qrLabelModal').classList.remove('active');
  document.body.classList.remove('printing-qr-labels');
}

function triggerBrowserPrintQr() {
  document.body.classList.add('printing-qr-labels');
  window.print();
  setTimeout(() => document.body.classList.remove('printing-qr-labels'), 400);
}

// ==========================================
// 6. DIGITAL HANDOVER & CERTIFICATE PDF
// ==========================================
function openHandoverModal(assetId) {
  const asset = allAssetsCache.find(a => Number(a.id) === Number(assetId));
  if (!asset) return;
  currentHandoverAssetId = Number(assetId);
  const sum = $('handoverModalSummary');
  if (sum) {
    const statusLine = asset.handover_accepted_at
      ? `<span style="color:var(--success-text); font-weight:700;">Accepted by ${escapeHtml(asset.handover_accepted_by)} on ${escapeHtml(asset.handover_accepted_at.slice(0, 10))}</span>`
      : `<span style="color:var(--warning-text); font-weight:600;">Awaiting digital sign-off by assignee</span>`;
    sum.innerHTML = `
      <div><strong>Asset #${asset.id}:</strong> ${escapeHtml(asset.manufacturer || '')} ${escapeHtml(asset.model || '')} (<code>${escapeHtml(asset.serial_number || asset.barcode)}</code>)</div>
      <div style="margin-top:4px;"><strong>Assigned To:</strong> ${escapeHtml(asset.assigned_to || 'Unassigned')} &bull; <strong>Status:</strong> ${statusLine}</div>
    `;
  }
  if ($('handoverConditionNotes')) $('handoverConditionNotes').value = asset.handover_notes || '';
  if ($('handoverSignature')) $('handoverSignature').value = asset.handover_accepted_by || (CURRENT_USER && (CURRENT_USER.full_name || CURRENT_USER.username)) || '';
  if ($('handoverConfirmCheck')) $('handoverConfirmCheck').checked = Boolean(asset.handover_accepted_at);
  if ($('handoverModal')) $('handoverModal').classList.add('active');
}

function closeHandoverModal() {
  if ($('handoverModal')) $('handoverModal').classList.remove('active');
}

async function submitHandoverAcceptance() {
  if (!currentHandoverAssetId) return;
  if ($('handoverConfirmCheck') && !$('handoverConfirmCheck').checked) {
    toast('Please check the confirmation checkbox to accept handover', 'error');
    return;
  }
  const notes = $('handoverConditionNotes') ? $('handoverConditionNotes').value.trim() : '';
  const signature = $('handoverSignature') ? $('handoverSignature').value.trim() : '';
  try {
    const res = await api(`/api/assets/${currentHandoverAssetId}/handover/accept`, {
      method: 'POST',
      body: JSON.stringify({ notes, signature })
    });
    toast(res.message || 'Handover accepted!', 'success');
    closeHandoverModal();
    await Promise.all([loadAssets(), itamProRefreshAlerts()]);
  } catch (err) {
    toast(err.message || 'Handover acceptance failed', 'error');
  }
}

function downloadCurrentHandoverPdf() {
  if (!currentHandoverAssetId) return;
  window.location.href = `/api/assets/${currentHandoverAssetId}/handover.pdf`;
}

// ==========================================
// 7. REPAIRS & MAINTENANCE TICKETS
// ==========================================
async function loadRepairsView() {
  try {
    const res = await api('/api/repairs');
    allRepairsCache = res.repairs || [];
    if ($('repairsStatOpen')) $('repairsStatOpen').textContent = String(res.open_count || 0);
    if ($('repairsStatTotal')) $('repairsStatTotal').textContent = String(allRepairsCache.length);
    if ($('repairsStatCost')) $('repairsStatCost').textContent = formatMoney(res.total_cost || 0, 'INR');

    const tbody = $('repairsTableBody');
    if (!tbody) return;
    if (!allRepairsCache.length) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; padding:32px; color:var(--text-secondary);">No maintenance or repair tickets recorded yet.</td></tr>';
      return;
    }
    const todayStr = new Date().toISOString().slice(0, 10);
    tbody.innerHTML = allRepairsCache.map(r => {
      const stCls = r.status === 'Resolved' ? 'available' : 'repair';
      const isOverdue = r.status !== 'Resolved' && r.expected_return_date && r.expected_return_date < todayStr;
      return `
        <tr>
          <td><strong>#R-${r.id}</strong>${r.ticket_ref ? `<div style="font-size:10.5px; color:var(--text-secondary);">${escapeHtml(r.ticket_ref)}</div>` : ''}</td>
          <td><div><strong>Asset #${r.asset_id}</strong> &bull; ${escapeHtml(r.manufacturer || '')} ${escapeHtml(r.model || '')}</div><div style="font-size:11px;"><code>${escapeHtml(r.serial_number || '')}</code></div></td>
          <td><div><strong>${escapeHtml(r.issue_title)}</strong></div><div style="font-size:11px; color:var(--text-secondary);">${escapeHtml(r.vendor_name || 'Internal IT')}${r.is_warranty_claim ? ' • Warranty Claim' : ''}</div></td>
          <td style="font-size:11.5px;">Sent: ${escapeHtml(r.sent_date || '-')}${r.expected_return_date ? `<br>ETA: ${escapeHtml(r.expected_return_date)}` : ''}${isOverdue ? `<div><span style="color:#DC2626; font-weight:700; font-size:10.5px;">SLA Overdue</span></div>` : ''}</td>
          <td>${formatMoney(r.cost || 0, r.currency || 'INR')}</td>
          <td style="text-align:center;"><span class="badge-status ${stCls}"><span class="dot"></span> ${escapeHtml(r.status)}</span></td>
          <td style="text-align:right; white-space:nowrap;">
            ${r.status !== 'Resolved' && isAdminOrAbove() ? `<button class="btn btn-secondary btn-sm" onclick="resolveRepairTicket(${Number(r.id)})">Mark Resolved</button>` : ''}
            ${isSuperAdmin() ? `<button class="btn btn-danger btn-sm" onclick="deleteRepairTicket(${Number(r.id)})">Delete</button>` : ''}
          </td>
        </tr>
      `;
    }).join('');
  } catch (err) {}
}

async function openRepairModal(assetId = null) {
  try {
    if (!allAssetsCache.length) await loadAssets();
    const sel = $('repairAssetSelect');
    if (sel) {
      sel.innerHTML = allAssetsCache.map(a => `<option value="${a.id}" ${Number(a.id) === Number(assetId) ? 'selected' : ''}>#${a.id} — ${escapeHtml(a.serial_number || a.barcode)} (${escapeHtml(a.manufacturer || '')} ${escapeHtml(a.model || '')})</option>`).join('');
    }
    const histBox = $('repairHistoryList');
    if (histBox) {
      if (assetId) {
        const res = await api(`/api/assets/${assetId}/repairs`);
        const reps = res.repairs || [];
        histBox.innerHTML = reps.length
          ? `<div style="font-size:12px; font-weight:700; margin-bottom:6px;">Ticket History (Total: ${formatMoney(res.total_cost || 0, 'INR')})</div>` +
            reps.map(r => `<div style="display:flex; justify-content:space-between; align-items:center; padding:6px 10px; border:1px solid var(--border-color); border-radius:6px; margin-bottom:6px; font-size:12px;">
              <div><strong>${escapeHtml(r.issue_title)}</strong> &bull; ${escapeHtml(r.status)} &bull; ${formatMoney(r.cost || 0, r.currency || 'INR')}</div>
              ${r.status !== 'Resolved' ? `<button type="button" class="btn btn-secondary btn-sm" onclick="resolveRepairTicket(${Number(r.id)}, ${Number(assetId)})">Resolve</button>` : ''}
            </div>`).join('')
          : '<div style="font-size:12px; color:var(--text-secondary);">No prior repair tickets for this asset.</div>';
      } else {
        histBox.innerHTML = '';
      }
    }
    if ($('repairModal')) $('repairModal').classList.add('active');
  } catch (err) {}
}

function closeRepairModal() {
  if ($('repairModal')) $('repairModal').classList.remove('active');
}

async function submitRepairForm(event) {
  if (event) event.preventDefault();
  const assetId = $('repairAssetSelect') ? Number($('repairAssetSelect').value) : 0;
  if (!assetId) return;
  try {
    const res = await api(`/api/assets/${assetId}/repairs`, {
      method: 'POST',
      body: JSON.stringify({
        issue_title: $('repairIssueTitle').value.trim(),
        vendor_name: $('repairVendor').value.trim(),
        ticket_ref: $('repairTicketRef').value.trim(),
        cost: Number($('repairCost').value || 0),
        expected_return_date: $('repairExpectedReturn').value,
        issue_details: $('repairIssueDetails').value.trim(),
        is_warranty_claim: $('repairIsWarranty').checked
      })
    });
    toast(res.message || 'Repair ticket logged', 'success');
    $('repairForm').reset();
    closeRepairModal();
    await Promise.all([loadStats(), loadAssets(), loadRepairsView(), itamProRefreshAlerts()]);
  } catch (err) {
    toast(err.message || 'Failed to log repair', 'error');
  }
}

async function resolveRepairTicket(repairId, reopenAssetId = null) {
  try {
    await api(`/api/repairs/${repairId}`, {
      method: 'PUT',
      body: JSON.stringify({ status: 'Resolved' })
    });
    toast(`Repair #R-${repairId} resolved & asset status restored`, 'success');
    if (reopenAssetId) await openRepairModal(reopenAssetId);
    await Promise.all([loadStats(), loadAssets(), loadRepairsView(), itamProRefreshAlerts()]);
  } catch (err) {
    toast(err.message || 'Failed to resolve repair', 'error');
  }
}

async function deleteRepairTicket(repairId) {
  if (!confirm(`Delete repair ticket #R-${repairId}?`)) return;
  try {
    await api(`/api/repairs/${repairId}`, { method: 'DELETE' });
    toast('Repair ticket deleted', 'info');
    await Promise.all([loadAssets(), loadRepairsView(), itamProRefreshAlerts()]);
  } catch (err) {
    toast(err.message || 'Failed to delete repair', 'error');
  }
}

// ==========================================
// 8. SOFTWARE LICENSES & SUBSCRIPTIONS
// ==========================================
async function loadLicensesView() {
  try {
    const res = await api('/api/licenses');
    allLicensesCache = res.licenses || [];
    const totalSeats = Number(res.total_seats || 0);
    const usedSeats = Number(res.used_seats || 0);
    if ($('licStatCount')) $('licStatCount').textContent = String(allLicensesCache.length);
    if ($('licStatUsedSeats')) $('licStatUsedSeats').textContent = String(usedSeats);
    if ($('licStatAvailSeats')) $('licStatAvailSeats').textContent = String(Math.max(0, totalSeats - usedSeats));

    const tbody = $('licensesTableBody');
    if (!tbody) return;
    if (!allLicensesCache.length) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; padding:32px; color:var(--text-secondary);">No software licenses configured yet.</td></tr>';
      return;
    }
    tbody.innerHTML = allLicensesCache.map(l => {
      const assignChips = (l.assignments || []).map(a =>
        `<span class="code-badge" style="display:inline-flex; align-items:center; gap:4px; margin:2px;">${escapeHtml(a.assigned_to || 'Asset #' + a.asset_id)}${isAdminOrAbove() ? ` <a href="#" onclick="revokeLicenseSeat(${Number(a.id)}); return false;" style="color:#DC2626; text-decoration:none; font-weight:700;">&times;</a>` : ''}</span>`
      ).join('');
      return `
        <tr>
          <td><strong>${escapeHtml(l.software_name)}</strong><div style="font-size:11px; color:var(--text-secondary);">${escapeHtml(l.vendor || '')}</div></td>
          <td><div>${escapeHtml(l.license_type)}</div>${l.license_key ? `<code style="font-size:11px;">${escapeHtml(l.license_key)}</code>` : ''}</td>
          <td><strong>${l.seats_used} / ${l.seats_total}</strong> <span style="font-size:11px; color:${l.seats_available > 0 ? 'var(--success-text)' : 'var(--warning-text)'};">(${l.seats_available} free)</span></td>
          <td>${escapeHtml(l.renewal_date || '—')}</td>
          <td>${l.cost !== null && l.cost !== undefined ? formatMoney(l.cost, l.currency || 'INR') : '—'}</td>
          <td>${assignChips || '<span style="color:var(--text-muted); font-size:11.5px;">Unassigned</span>'}</td>
          <td style="text-align:right; white-space:nowrap;">
            ${isAdminOrAbove() ? `
              <button class="btn btn-secondary btn-sm" onclick="openLicenseAssignModal(${Number(l.id)})">Assign Seat</button>
              <button class="btn btn-secondary btn-sm" onclick="openLicenseFormModal(${Number(l.id)})">Edit</button>
            ` : ''}
            ${isSuperAdmin() ? `<button class="btn btn-danger btn-sm" onclick="deleteLicenseItem(${Number(l.id)})">Delete</button>` : ''}
          </td>
        </tr>
      `;
    }).join('');
  } catch (err) {}
}

function openLicenseFormModal(licId = null) {
  const form = $('licenseForm');
  if (form) form.reset();
  if ($('licEditId')) $('licEditId').value = licId ? String(licId) : '';
  if ($('licenseModalTitle')) $('licenseModalTitle').textContent = licId ? 'Edit Software License' : 'Add Software License';
  if (licId) {
    const lic = allLicensesCache.find(x => Number(x.id) === Number(licId));
    if (lic) {
      $('licName').value = lic.software_name || '';
      $('licVendor').value = lic.vendor || '';
      $('licType').value = lic.license_type || 'Subscription';
      $('licSeatsTotal').value = lic.seats_total || 1;
      $('licRenewalDate').value = lic.renewal_date || '';
      $('licCost').value = lic.cost ?? '';
      $('licKey').value = lic.license_key || '';
      $('licNotes').value = lic.notes || '';
    }
  }
  if ($('licenseFormModal')) $('licenseFormModal').classList.add('active');
}

function closeLicenseFormModal() {
  if ($('licenseFormModal')) $('licenseFormModal').classList.remove('active');
}

async function submitLicenseForm(event) {
  if (event) event.preventDefault();
  const id = $('licEditId').value;
  const payload = {
    software_name: $('licName').value.trim(),
    vendor: $('licVendor').value.trim(),
    license_type: $('licType').value,
    seats_total: Number($('licSeatsTotal').value || 1),
    renewal_date: $('licRenewalDate').value,
    cost: $('licCost').value !== '' ? Number($('licCost').value) : null,
    license_key: $('licKey').value.trim(),
    notes: $('licNotes').value.trim()
  };
  try {
    const res = await api(id ? `/api/licenses/${id}` : '/api/licenses', {
      method: id ? 'PUT' : 'POST',
      body: JSON.stringify(payload)
    });
    toast(res.message || 'License saved', 'success');
    closeLicenseFormModal();
    await loadLicensesView();
  } catch (err) {
    toast(err.message || 'Failed to save license', 'error');
  }
}

async function openLicenseAssignModal(licId) {
  if (!allEmployeesCache.length) await loadEmployees();
  if ($('assignLicId')) $('assignLicId').value = String(licId);
  const sel = $('assignLicEmployeeSelect');
  if (sel) {
    sel.innerHTML = allEmployeesCache.map(e => `<option value="${e.id}">${escapeHtml(e.name)}${e.department ? ' (' + escapeHtml(e.department) + ')' : ''}</option>`).join('');
  }
  if ($('licenseAssignModal')) $('licenseAssignModal').classList.add('active');
}

function closeLicenseAssignModal() {
  if ($('licenseAssignModal')) $('licenseAssignModal').classList.remove('active');
}

async function submitLicenseSeatAssign() {
  const licId = Number($('assignLicId').value || 0);
  const empId = Number($('assignLicEmployeeSelect').value || 0);
  if (!licId || !empId) return;
  try {
    const res = await api(`/api/licenses/${licId}/assign`, {
      method: 'POST',
      body: JSON.stringify({ employee_id: empId })
    });
    toast(res.message || 'Seat assigned', 'success');
    closeLicenseAssignModal();
    await loadLicensesView();
  } catch (err) {
    toast(err.message || 'Failed to assign seat', 'error');
  }
}

async function revokeLicenseSeat(assignId) {
  try {
    await api(`/api/licenses/assignments/${assignId}`, { method: 'DELETE' });
    toast('Seat revoked', 'info');
    await loadLicensesView();
  } catch (err) {
    toast(err.message || 'Failed to revoke seat', 'error');
  }
}

async function deleteLicenseItem(licId) {
  if (!confirm('Delete this software license and all its seat assignments?')) return;
  try {
    await api(`/api/licenses/${licId}`, { method: 'DELETE' });
    toast('License deleted', 'info');
    await loadLicensesView();
  } catch (err) {
    toast(err.message || 'Failed to delete license', 'error');
  }
}

// ==========================================
// 9. EMPLOYEE OFFBOARDING & CLEARANCE PDF
// ==========================================
function openEmployeeOffboardModalFromDetail() {
  const modal = $('employeeDetailModal');
  const empId = modal ? Number(modal.dataset.employeeId || 0) : 0;
  if (!empId) return;
  openOffboardModal(empId);
}

function downloadCurrentEmployeeClearancePdf() {
  const empId = currentOffboardEmpId || Number(($('employeeDetailModal') && $('employeeDetailModal').dataset.employeeId) || 0);
  if (!empId) return;
  window.location.href = `/api/employees/${empId}/clearance.pdf`;
}

async function openOffboardModal(empId) {
  currentOffboardEmpId = Number(empId);
  const box = $('offboardChecklistContainer');
  if (box) box.innerHTML = 'Loading assigned assets & licenses...';
  if ($('offboardModal')) $('offboardModal').classList.add('active');

  try {
    const res = await api(`/api/employees/${empId}/offboarding`);
    const emp = res.employee || {};
    const assets = res.assets || [];
    const lics = res.licenses || [];
    if ($('offboardModalTitle')) $('offboardModalTitle').textContent = `Offboarding & IT Clearance — ${emp.name || 'Employee'}`;

    const assetsHtml = assets.length
      ? assets.map(a => `
        <div class="offboard-asset-row" data-asset-id="${a.id}" style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:8px 10px; border:1px solid var(--border-color); border-radius:6px; margin-bottom:6px; font-size:12px;">
          <div>
            <strong>#${a.id} ${escapeHtml(a.manufacturer || '')} ${escapeHtml(a.model || '')}</strong>
            <div><code>${escapeHtml(a.serial_number || a.barcode)}</code> &bull; ${escapeHtml(a.asset_type)}</div>
          </div>
          <div style="display:flex; align-items:center; gap:6px;">
            <select class="form-control offboard-return-status" style="width:125px; height:28px; font-size:11.5px; padding:2px 6px;">
              <option value="Available">Return: Available</option>
              <option value="In Repair">Damaged / Repair</option>
              <option value="Retired">Retired</option>
            </select>
            <input type="text" class="form-control offboard-cond-note" placeholder="Condition..." style="width:130px; height:28px; font-size:11.5px; padding:2px 6px;">
          </div>
        </div>
      `).join('')
      : '<div style="font-size:12.5px; color:var(--success-text); padding:6px 0;">Zero hardware devices currently assigned.</div>';

    const licHtml = lics.length
      ? `<div style="margin-top:8px; font-size:12px;"><strong>Assigned Software Seats (${lics.length}):</strong> ${lics.map(l => escapeHtml(l.software_name)).join(', ')}</div>`
      : '';

    if (box) box.innerHTML = assetsHtml + licHtml;
  } catch (err) {
    if (box) box.innerHTML = `<div style="color:var(--danger-text);">${escapeHtml(err.message)}</div>`;
  }
}

function closeOffboardModal() {
  if ($('offboardModal')) $('offboardModal').classList.remove('active');
}

async function submitEmployeeOffboarding() {
  if (!currentOffboardEmpId) return;
  const returns = [];
  document.querySelectorAll('#offboardChecklistContainer .offboard-asset-row').forEach(row => {
    returns.push({
      asset_id: Number(row.dataset.assetId),
      return_status: row.querySelector('.offboard-return-status').value,
      condition_notes: row.querySelector('.offboard-cond-note').value.trim()
    });
  });
  try {
    const res = await api(`/api/employees/${currentOffboardEmpId}/offboard`, {
      method: 'POST',
      body: JSON.stringify({
        returns,
        revoke_licenses: $('offboardRevokeLicenses') ? $('offboardRevokeLicenses').checked : true,
        mark_inactive: $('offboardMarkInactive') ? $('offboardMarkInactive').checked : true,
        notes: $('offboardExitNotes') ? $('offboardExitNotes').value.trim() : ''
      })
    });
    toast(res.message || 'Offboarding completed!', 'success');
    await Promise.all([loadStats(), loadAssets(), loadEmployees(), loadRecentAssets(), itamProRefreshAlerts()]);
    if (res.clearance_pdf_url) {
      window.location.href = res.clearance_pdf_url;
    }
    closeOffboardModal();
    closeEmployeeDetailModal();
  } catch (err) {
    toast(err.message || 'Offboarding failed', 'error');
  }
}

// ==========================================
// 10. BACKUPS, RECOVERY & NOTIFICATION SETTINGS
// ==========================================
async function loadBackupsAndNotifSettings() {
  if (typeof loadBrandingSettings === 'function') loadBrandingSettings();
  try {
    const nRes = await api('/api/settings/notifications');
    const s = nRes.settings || {};
    if ($('notifLeadDays')) $('notifLeadDays').value = s.warranty_lead_days ?? 30;
    if ($('notifStaleDays')) $('notifStaleDays').value = s.stale_agent_days ?? 30;
    if ($('notifWebhookUrl')) $('notifWebhookUrl').value = s.webhook_url || '';
    if ($('notifSmtpHost')) $('notifSmtpHost').value = s.smtp_host || '';
    if ($('notifSmtpPort')) $('notifSmtpPort').value = s.smtp_port ?? 587;
    if ($('notifSmtpUser')) $('notifSmtpUser').value = s.smtp_username || '';
    if ($('notifSmtpPass')) $('notifSmtpPass').value = s.has_smtp_password ? '********' : '';
    if ($('notifSmtpTo')) $('notifSmtpTo').value = s.smtp_to || '';
    if ($('notifDailyDigest')) $('notifDailyDigest').checked = Boolean(s.daily_digest_enabled);
  } catch (err) {}

  if (isSuperAdmin()) {
    await refreshBackupsList();
  }
}

async function saveNotificationSettings() {
  try {
    const res = await api('/api/settings/notifications', {
      method: 'PUT',
      body: JSON.stringify({
        warranty_lead_days: Number($('notifLeadDays').value || 30),
        stale_agent_days: Number($('notifStaleDays').value || 30),
        webhook_url: $('notifWebhookUrl').value.trim(),
        smtp_host: $('notifSmtpHost').value.trim(),
        smtp_port: Number($('notifSmtpPort').value || 587),
        smtp_username: $('notifSmtpUser').value.trim(),
        smtp_password: $('notifSmtpPass').value,
        smtp_to: $('notifSmtpTo').value.trim(),
        daily_digest_enabled: $('notifDailyDigest').checked
      })
    });
    toast(res.message || 'Alert preferences saved', 'success');
    itamProRefreshAlerts();
  } catch (err) {
    toast(err.message || 'Failed to save alert settings', 'error');
  }
}

async function refreshBackupsList() {
  if (!isSuperAdmin()) return;
  const box = $('backupListContainer');
  try {
    const res = await api('/api/backups');
    const sched = res.schedule || {};
    if ($('backupSchedEnabled')) $('backupSchedEnabled').checked = sched.enabled !== false;
    if ($('backupKeepLast')) $('backupKeepLast').value = sched.keep_last ?? 14;
    const items = res.backups || [];
    if (!box) return;
    const warnBanner = res.permission_warning
      ? `<div style="margin-bottom:8px; padding:7px 9px; border-radius:6px; background:#FEF3C7; color:#92400E; font-size:11.5px; border:1px solid #FDE68A;">${escapeHtml(res.permission_warning)}</div>`
      : '';
    if (!items.length) {
      box.innerHTML = warnBanner + '<div style="color:var(--text-secondary); padding:8px;">No backups generated yet. Click "+ Backup Now".</div>';
      return;
    }
    box.innerHTML = warnBanner + items.map(b => `
      <div style="display:flex; align-items:center; justify-content:space-between; gap:8px; padding:6px 4px; border-bottom:1px solid var(--border-color);">
        <div>
          <div style="font-weight:600;"><code>${escapeHtml(b.filename)}</code></div>
          <div style="font-size:11px; color:var(--text-secondary);">${formatTransferBytes(b.size_bytes)} &bull; ${escapeHtml((b.created_at || '').slice(0, 19).replace('T', ' '))}</div>
        </div>
        <div style="display:flex; gap:5px;">
          <a class="btn btn-secondary btn-sm" href="/api/backups/${encodeURIComponent(b.filename)}/download">Download</a>
          <button type="button" class="btn btn-secondary btn-sm" data-filename="${escapeHtml(b.filename)}" onclick="restoreBackupArchive(this.dataset.filename)">Restore</button>
          <button type="button" class="btn btn-danger btn-sm" data-filename="${escapeHtml(b.filename)}" onclick="deleteBackupArchive(this.dataset.filename)">Del</button>
        </div>
      </div>
    `).join('');
  } catch (err) {
    if (box) box.innerHTML = '<div style="color:var(--danger-text);">Failed to load backups.</div>';
  }
}

async function createManualBackupNow() {
  try {
    const res = await api('/api/backups/create', { method: 'POST' });
    toast(res.message || 'Backup created!', res.backup && res.backup.warning ? 'warning' : 'success');
    await refreshBackupsList();
  } catch (err) {
    toast(err.message || 'Backup failed', 'error');
  }
}

async function saveBackupSettings() {
  try {
    const res = await api('/api/backups/settings', {
      method: 'PUT',
      body: JSON.stringify({
        enabled: $('backupSchedEnabled').checked,
        keep_last: Number($('backupKeepLast').value || 14)
      })
    });
    toast(res.message || 'Backup schedule saved', 'success');
  } catch (err) {
    toast(err.message || 'Failed to update schedule', 'error');
  }
}

async function restoreBackupArchive(filename) {
  const conf = prompt(`Type RESTORE to overwrite current database tables and bills from ${filename}:`);
  if (!conf || conf.trim().toUpperCase() !== 'RESTORE') return;
  try {
    const res = await api(`/api/backups/${encodeURIComponent(filename)}/restore`, {
      method: 'POST',
      body: JSON.stringify({ confirm_text: 'RESTORE' })
    });
    toast(res.message || 'Backup restored!', 'success');
    await Promise.all([loadStats(), loadAssets(), loadEmployees(), loadRecentAssets(), itamProRefreshAlerts()]);
  } catch (err) {
    toast(err.message || 'Restore failed', 'error');
  }
}

async function deleteBackupArchive(filename) {
  if (!confirm(`Delete backup archive ${filename}?`)) return;
  try {
    await api(`/api/backups/${encodeURIComponent(filename)}`, { method: 'DELETE' });
    toast('Backup deleted', 'info');
    await refreshBackupsList();
  } catch (err) {
    toast(err.message || 'Delete failed', 'error');
  }
}

// ==========================================
// 11. SAVED FILTERS & INSTALLED SOFTWARE MODAL
// ==========================================
function _getSavedFilters() {
  try {
    return JSON.parse(localStorage.getItem('itam_saved_filters') || '[]') || [];
  } catch (e) {
    return [];
  }
}

function renderSavedFiltersBar() {
  const bar = $('savedFiltersBar');
  if (!bar) return;
  const list = _getSavedFilters();
  if (!list.length) {
    bar.style.display = 'none';
    bar.innerHTML = '';
    return;
  }
  bar.style.display = 'flex';
  bar.innerHTML = '<span style="font-size:11.5px; color:var(--text-secondary); font-weight:600;">Saved Filters:</span>' +
    list.map((f, idx) => `
      <span class="code-badge" style="display:inline-flex; align-items:center; gap:6px; cursor:pointer;">
        <span onclick="applySavedFilterPreset(${idx})">${escapeHtml(f.name)}</span>
        <a href="#" onclick="deleteSavedFilterPreset(${idx}); return false;" style="color:#DC2626; font-weight:700; text-decoration:none;">&times;</a>
      </span>
    `).join('');
}

function saveCurrentInventoryFilter() {
  const name = prompt('Name for this saved filter preset:');
  if (!name || !name.trim()) return;
  const list = _getSavedFilters();
  list.push({
    name: name.trim().slice(0, 40),
    q: $('searchInput') ? $('searchInput').value.trim() : '',
    status: currentFilter,
    type: currentType,
    os: currentOs,
    osVersion: currentOsVersion
  });
  try { localStorage.setItem('itam_saved_filters', JSON.stringify(list.slice(-12))); } catch (e) {}
  renderSavedFiltersBar();
  toast(`Filter "${name.trim()}" saved`, 'success');
}

function applySavedFilterPreset(idx) {
  const f = _getSavedFilters()[idx];
  if (!f) return;
  if ($('searchInput')) $('searchInput').value = f.q || '';
  currentFilter = f.status || 'All';
  currentType = f.type || 'All';
  currentOs = f.os || 'All';
  currentOsVersion = f.osVersion || 'All';
  currentInventoryPage = 1;
  document.querySelectorAll('.filter-pills .pill-btn').forEach(btn => btn.classList.toggle('active', btn.dataset.status === currentFilter));
  if ($('osFilterSelect')) $('osFilterSelect').value = currentOs;
  populateOsVersionDropdown();
  updateSidebarCategoryActiveState();
  loadAssets();
}

function deleteSavedFilterPreset(idx) {
  const list = _getSavedFilters().filter((_, i) => i !== idx);
  try { localStorage.setItem('itam_saved_filters', JSON.stringify(list)); } catch (e) {}
  renderSavedFiltersBar();
}

function openInstalledSwModal(assetId) {
  const asset = allAssetsCache.find(a => Number(a.id) === Number(assetId));
  if (!asset) return;
  const apps = asset.installed_software_list || [];
  if ($('installedSwModalTitle')) $('installedSwModalTitle').textContent = `Installed Software — Asset #${asset.id} (${asset.device_name || asset.serial_number})`;
  if ($('installedSwModalBody')) {
    $('installedSwModalBody').innerHTML = apps.length
      ? `<table class="enterprise-table"><thead><tr><th>Package / Application</th><th>Version</th></tr></thead><tbody>${apps.map(a => `<tr><td><strong>${escapeHtml(a.name)}</strong></td><td><code>${escapeHtml(a.version || '-')}</code></td></tr>`).join('')}</tbody></table>`
      : '<div style="color:var(--text-secondary);">No installed software telemetry recorded for this asset yet.</div>';
  }
  if ($('installedSwModal')) $('installedSwModal').classList.add('active');
}

function closeInstalledSwModal() {
  if ($('installedSwModal')) $('installedSwModal').classList.remove('active');
}

// ==========================================
// 12. SUPER ADMIN ORGANIZATION BRANDING
// ==========================================
const DEFAULT_BRAND_SVG = `
  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
    <rect x="2" y="2" width="20" height="8" rx="2" ry="2"></rect>
    <rect x="2" y="14" width="20" height="8" rx="2" ry="2"></rect>
    <line x1="6" y1="6" x2="6.01" y2="6"></line>
    <line x1="6" y1="18" x2="6.01" y2="18"></line>
  </svg>
`;

function applyBrandingToDom(b) {
  if (!b) return;
  window.APP_BRANDING = b;
  const appName = b.app_name || 'IT Asset Manager';
  const appSub = b.app_subtitle || 'Enterprise v2.2';

  document.title = `${appName} — Hardware & Barcode Inventory`;
  if ($('sidebarBrandTitle')) $('sidebarBrandTitle').textContent = appName;
  if ($('sidebarBrandSubtitle')) $('sidebarBrandSubtitle').textContent = appSub;
  if ($('topbarBrandBreadcrumb')) $('topbarBrandBreadcrumb').textContent = appName;
  if ($('brandingAppName')) $('brandingAppName').value = appName;
  if ($('brandingAppSubtitle')) $('brandingAppSubtitle').value = appSub;
  if ($('brandingPublicBaseUrl')) $('brandingPublicBaseUrl').value = b.public_base_url || '';
  if (typeof updateAgentCommandBoxes === 'function') updateAgentCommandBoxes();
  if ($('currentServerLabel') && typeof getServerBaseUrl === 'function') {
    $('currentServerLabel').textContent = getServerBaseUrl();
  }

  const sideBox = $('sidebarBrandLogoBox');
  const prevBox = $('brandingPreviewBox');
  if (b.has_logo && b.logo_url) {
    if (sideBox) {
      sideBox.style.background = 'rgba(255,255,255,0.95)';
      sideBox.style.padding = '2px';
      sideBox.innerHTML = `<img src="${escapeHtml(b.logo_url)}" alt="${escapeHtml(appName)}" style="width:100%;height:100%;object-fit:contain;border-radius:4px;">`;
    }
    if (prevBox) {
      prevBox.innerHTML = `<img src="${escapeHtml(b.logo_url)}" alt="${escapeHtml(appName)}" style="width:100%;height:100%;object-fit:contain;">`;
    }
  } else {
    if (sideBox) {
      sideBox.style.background = '';
      sideBox.style.padding = '';
      sideBox.innerHTML = DEFAULT_BRAND_SVG;
    }
    if (prevBox) {
      prevBox.innerHTML = '<span style="font-size:11px; color:var(--text-secondary);">Default Icon</span>';
    }
  }
}

async function loadBrandingSettings() {
  try {
    const res = await api('/api/settings/branding');
    if (res && res.branding) applyBrandingToDom(res.branding);
  } catch (err) {}
}

function useCurrentOriginForPublicUrl() {
  if ($('brandingPublicBaseUrl')) {
    $('brandingPublicBaseUrl').value = `${window.location.protocol}//${window.location.host}`;
  }
}

async function saveBrandingName() {
  if (!isSuperAdmin()) return;
  const appName = $('brandingAppName') ? $('brandingAppName').value.trim() : '';
  const appSub = $('brandingAppSubtitle') ? $('brandingAppSubtitle').value.trim() : '';
  const publicBaseUrl = $('brandingPublicBaseUrl') ? $('brandingPublicBaseUrl').value.trim() : '';
  if (!appName) {
    toast('Application / Company Name is required', 'error');
    return;
  }
  try {
    const res = await api('/api/settings/branding', {
      method: 'PUT',
      body: JSON.stringify({ app_name: appName, app_subtitle: appSub, public_base_url: publicBaseUrl })
    });
    applyBrandingToDom(res.branding);
    toast(res.message || 'Branding & domain updated!', 'success');
  } catch (err) {
    toast(err.message || 'Failed to update branding', 'error');
  }
}

async function uploadBrandingLogo(event) {
  if (!isSuperAdmin()) return;
  const file = event && event.target && event.target.files ? event.target.files[0] : null;
  if (!file) return;
  try {
    const fd = new FormData();
    fd.append('file', file);
    const resp = await fetch('/api/settings/branding/logo', {
      method: 'POST',
      headers: { 'X-Web-UI': '1', 'X-CSRF-Token': getCsrfToken() },
      body: fd
    });
    const res = await resp.json().catch(() => ({}));
    if (!resp.ok || !res.ok) throw new Error(res.error || `HTTP ${resp.status}`);
    applyBrandingToDom(res.branding);
    toast(res.message || 'Logo updated!', 'success');
  } catch (err) {
    toast(err.message || 'Logo upload failed', 'error');
  } finally {
    event.target.value = '';
  }
}

async function resetBrandingDefaults() {
  if (!isSuperAdmin()) return;
  if (!confirm('Reset organization logo and application name back to default?')) return;
  try {
    const res = await api('/api/settings/branding/reset', { method: 'POST' });
    applyBrandingToDom(res.branding);
    toast(res.message || 'Branding reset to default', 'info');
  } catch (err) {
    toast(err.message || 'Reset failed', 'error');
  }
}

// =============================================================================
// SUPER ADMIN EMPLOYEE HANDOVER REQUESTS QUEUE (ACCEPT / DECLINE -> STATUS)
// =============================================================================
let allHandoverRequestsCache = [];
let currentHandoverReqFilter = 'All';

function setHandoverReqFilter(statusVal) {
  currentHandoverReqFilter = statusVal || 'All';
  document.querySelectorAll('[data-hr-status]').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.hrStatus === currentHandoverReqFilter);
  });
  renderHandoverRequestsTable();
}

async function loadHandoverRequests() {
  if (!isSuperAdmin()) return;
  try {
    const data = await api('/api/handover-requests');
    allHandoverRequestsCache = Array.isArray(data.requests) ? data.requests : [];
    const counts = data.counts || {};
    if ($('hrStatTotal')) $('hrStatTotal').textContent = String(counts.total || allHandoverRequestsCache.length || 0);
    if ($('hrStatPending')) $('hrStatPending').textContent = String(counts.pending || 0);
    if ($('hrStatAccepted')) $('hrStatAccepted').textContent = String(counts.accepted || 0);
    if ($('hrStatDeclined')) $('hrStatDeclined').textContent = String(counts.declined || 0);
    const hrBadge = $('sidebarHandoverBadge');
    if (hrBadge) {
      const p = Number(counts.pending || 0);
      hrBadge.textContent = p > 99 ? '99+' : String(p);
      hrBadge.style.display = p > 0 ? 'inline-flex' : 'none';
    }
    renderHandoverRequestsTable();
  } catch (err) {
    toast('Failed to load handover requests: ' + err.message, 'error');
  }
}

function renderHandoverRequestsTable() {
  const tbody = $('handoverRequestsTableBody');
  if (!tbody) return;
  const list = currentHandoverReqFilter === 'All'
    ? allHandoverRequestsCache
    : allHandoverRequestsCache.filter(r => r.status === currentHandoverReqFilter);
  if ($('hrCountLabel')) {
    $('hrCountLabel').textContent = `Showing ${list.length} request${list.length === 1 ? '' : 's'}`;
  }
  if (!list.length) {
    tbody.innerHTML = `<tr><td colspan="7" style="text-align:center; padding:36px; color:var(--text-secondary);">No handover requests${currentHandoverReqFilter !== 'All' ? ` with status "${escapeHtml(currentHandoverReqFilter)}"` : ''}.</td></tr>`;
    return;
  }

  tbody.innerHTML = list.map(r => {
    const devLabel = [r.manufacturer, r.model].filter(Boolean).join(' ') || r.device_name || r.asset_type || `Asset #${r.asset_id}`;
    const sn = r.serial_number || r.barcode || `#${r.asset_id}`;
    const badgeClass = r.status === 'Accepted'
      ? 'available'
      : (r.status === 'Declined' ? 'retired' : (r.status === 'Pending' ? 'in-repair' : 'deprecated'));
    const decHtml = r.reviewed_by
      ? `<div style="font-weight:600; font-size:12.5px;">${escapeHtml(r.reviewed_by)}</div>
         <div style="font-size:11px; color:var(--text-secondary);">${r.approved_status ? 'Status &rarr; <strong>' + escapeHtml(r.approved_status) + '</strong>' : 'Kept current status'}${r.reviewed_at ? ' &bull; ' + escapeHtml(String(r.reviewed_at).slice(0, 10)) : ''}</div>
         ${r.review_notes ? `<div style="font-size:11.5px; color:var(--text-main); margin-top:2px;">${escapeHtml(r.review_notes)}</div>` : ''}`
      : `<span style="font-size:12px; color:var(--text-secondary);">${r.status === 'Pending' ? 'Awaiting review' : '—'}</span>`;

    return `
      <tr>
        <td>
          <strong>#${Number(r.id)}</strong>
          <div style="font-size:11px; color:var(--text-secondary);">${escapeHtml(String(r.created_at || '').slice(0, 19).replace('T', ' '))}</div>
        </td>
        <td>
          <div style="font-weight:600;">${escapeHtml(r.requested_by_name || r.requested_by_username)}</div>
          ${r.employee_department ? `<div style="font-size:11px; color:var(--text-secondary);">${escapeHtml(r.employee_department)}</div>` : ''}
          ${r.employee_email ? `<div style="font-size:11px; color:var(--text-secondary);">${escapeHtml(r.employee_email)}</div>` : ''}
        </td>
        <td>
          <div style="font-weight:600;">#${Number(r.asset_id)} &bull; ${escapeHtml(devLabel)}</div>
          <div style="font-size:11.5px; color:var(--text-secondary);"><span class="code-badge">${escapeHtml(sn)}</span> &bull; Current: <strong>${escapeHtml(r.current_asset_status || '—')}</strong></div>
        </td>
        <td>
          <div>Target: <span class="code-badge">${escapeHtml(r.requested_status || 'Available')}</span></div>
          <div style="font-size:12px; color:var(--text-secondary); margin-top:4px; max-width:260px;">${escapeHtml(r.reason || 'No notes provided')}</div>
        </td>
        <td>
          <span class="badge-status ${badgeClass}"><span class="dot"></span> ${escapeHtml(r.status)}</span>
        </td>
        <td>${decHtml}</td>
        <td style="text-align:right; white-space:nowrap;">
          ${r.status === 'Pending' ? `
            <div class="table-action-group">
              <button type="button" class="btn btn-primary btn-sm" data-req-id="${Number(r.id)}" onclick="openHandoverReviewModal(Number(this.dataset.reqId), 'accept')">Accept</button>
              <button type="button" class="btn btn-danger btn-sm" data-req-id="${Number(r.id)}" onclick="openHandoverReviewModal(Number(this.dataset.reqId), 'decline')">Decline</button>
            </div>
          ` : '<span style="font-size:11.5px; color:var(--text-secondary);">Reviewed</span>'}
        </td>
      </tr>
    `;
  }).join('');
}

function openHandoverReviewModal(reqId, decision) {
  const req = allHandoverRequestsCache.find(r => Number(r.id) === Number(reqId));
  if (!req) return;
  const isAccept = decision === 'accept';
  const devLabel = [req.manufacturer, req.model].filter(Boolean).join(' ') || req.device_name || req.asset_type || `Asset #${req.asset_id}`;
  const sn = req.serial_number || req.barcode || `#${req.asset_id}`;

  if ($('hrReviewReqId')) $('hrReviewReqId').value = String(req.id);
  if ($('hrReviewDecision')) $('hrReviewDecision').value = isAccept ? 'accept' : 'decline';
  if ($('hrReviewModalTitle')) {
    $('hrReviewModalTitle').textContent = isAccept
      ? `Accept Handover Request #${req.id}`
      : `Decline Handover Request #${req.id}`;
  }
  if ($('hrReviewSummary')) {
    $('hrReviewSummary').innerHTML = `
      <div><strong>Employee:</strong> ${escapeHtml(req.requested_by_name || req.requested_by_username)}</div>
      <div><strong>Device:</strong> #${Number(req.asset_id)} &bull; ${escapeHtml(devLabel)} (<code>${escapeHtml(sn)}</code>)</div>
      <div><strong>Requested Target Status:</strong> ${escapeHtml(req.requested_status || 'Available')}</div>
      ${req.reason ? `<div style="margin-top:4px; color:var(--text-secondary);"><strong>Employee Reason:</strong> ${escapeHtml(req.reason)}</div>` : ''}
    `;
  }
  if ($('hrReviewTargetStatusGroup')) {
    $('hrReviewTargetStatusGroup').style.display = isAccept ? 'block' : 'none';
  }
  if ($('hrReviewTargetStatus')) {
    $('hrReviewTargetStatus').value = req.requested_status || 'Available';
  }
  if ($('hrReviewNotes')) {
    $('hrReviewNotes').value = '';
    $('hrReviewNotes').placeholder = isAccept
      ? 'Optional inspection/receipt notes...'
      : 'Reason for declining request (sent to employee)...';
  }
  const btn = $('hrReviewSubmitBtn');
  if (btn) {
    btn.className = isAccept ? 'btn btn-primary btn-sm' : 'btn btn-danger btn-sm';
    btn.textContent = isAccept ? 'Accept & Update Device Status' : 'Decline Request';
  }
  if ($('handoverReviewModal')) $('handoverReviewModal').classList.add('active');
}

function closeHandoverReviewModal() {
  if ($('handoverReviewModal')) $('handoverReviewModal').classList.remove('active');
}

async function submitHandoverReview(event) {
  if (event) event.preventDefault();
  const reqId = Number($('hrReviewReqId')?.value || 0);
  const decision = ($('hrReviewDecision')?.value || 'accept').toLowerCase();
  const target_status = $('hrReviewTargetStatus')?.value || 'Available';
  const review_notes = ($('hrReviewNotes')?.value || '').trim();
  const btn = $('hrReviewSubmitBtn');
  if (!reqId) return;
  if (btn) btn.disabled = true;
  try {
    const payload = decision === 'accept'
      ? { decision: 'accept', target_status, review_notes }
      : { decision: 'decline', review_notes };
    const res = await api(`/api/handover-requests/${reqId}/review`, {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    closeHandoverReviewModal();
    toast(res.message || `Handover request #${reqId} ${decision}ed`, decision === 'accept' ? 'success' : 'info');
    await Promise.all([
      loadHandoverRequests(),
      itamProRefreshAlerts(),
      loadStats(),
      loadAssets(),
      loadRecentAssets(),
    ]);
  } catch (err) {
    toast(err.message || 'Review submission failed', 'error');
  } finally {
    if (btn) btn.disabled = false;
  }
}

