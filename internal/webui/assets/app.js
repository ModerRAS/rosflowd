(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };
  var state = {
    status: null,
    ips: [],
    sortKey: 'efficiency_bytes_per_conn_sec',
    sortDir: 'desc',
    filter: 'all',
    search: '',
    page: 1,
    pageSize: 50,
    timer: null,
    interval: 3000,
    loading: false,
    total: 0,
    totalIPs: 0,
    totalPages: 1,
    ipsSeq: 0,
    searchTimer: null,
    history: []
  };
  var CHART_POINTS = 240;

  function setText(id, text) {
    var node = $(id);
    if (node) node.textContent = text == null ? '—' : String(text);
  }
  function setClass(id, className) { var node = $(id); if (node) node.className = className; }
  function num(v) { var n = Number(v); return isFinite(n) ? n : 0; }
  function isNum(v) { return typeof v === 'number' && isFinite(v); }
  function fmtNum(v, digits) {
    if (v == null || v === '') return '—';
    var n = Number(v);
    if (!isFinite(n)) return '—';
    return n.toLocaleString('zh-CN', { maximumFractionDigits: digits == null ? 1 : digits });
  }
  function fmtSigned(v, digits) {
    if (v == null || !isFinite(Number(v))) return '—';
    var n = Number(v);
    var d = digits == null ? 3 : digits;
    return (n >= 0 ? '+' : '') + n.toFixed(d);
  }
  function fmtBytes(v, digits) {
    if (v == null || !isFinite(Number(v))) return '—';
    var n = Number(v);
    var sign = n < 0 ? '-' : '';
    n = Math.abs(n);
    var units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
    var i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    var d = digits == null ? (i === 0 ? 0 : 2) : digits;
    if (i === 0) return sign + Math.round(n) + ' B';
    return sign + n.toFixed(d) + ' ' + units[i];
  }
  function fmtRate(v) { return (v == null || !isFinite(Number(v))) ? '—' : fmtBytes(v, 2) + '/s'; }
  function fmtCE(v) { return (v == null || !isFinite(Number(v))) ? '—' : fmtBytes(v, 2) + '/s·连接'; }
  function fmtConnSec(v) {
    if (v == null || !isFinite(Number(v))) return '—';
    var n = Number(v);
    return (n >= 100 ? n.toFixed(0) : n.toFixed(1)) + ' s';
  }
  function parseDate(v) {
    if (!v) return null;
    var d = new Date(v);
    if (isNaN(d.getTime()) || d.getUTCFullYear() <= 1) return null;
    return d;
  }
  function fmtRelative(v) {
    var d = parseDate(v);
    if (!d) return '—';
    var sec = Math.max(0, (Date.now() - d.getTime()) / 1000);
    if (sec < 2) return '刚刚';
    if (sec < 60) return Math.floor(sec) + ' 秒前';
    if (sec < 3600) return Math.floor(sec / 60) + ' 分钟前';
    if (sec < 86400) return Math.floor(sec / 3600) + ' 小时前';
    return Math.floor(sec / 86400) + ' 天前';
  }
  function pad2(n) { return n < 10 ? '0' + n : String(n); }
  function fmtClock(d) { return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds()); }
  function fmtDateTime(v) {
    var d = parseDate(v);
    if (!d) return '—';
    return d.getFullYear() + '-' + pad2(d.getMonth() + 1) + '-' + pad2(d.getDate()) + ' ' + fmtClock(d);
  }
  function setPill(id, cls, text) { var n = $(id); if (!n) return; n.className = 'pill ' + cls; n.textContent = text; }
  function make(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  function cssVar(name) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  }

  function renderStatus(s) {
    var pid = s.pid || {};
    var tel = s.telemetry || {};
    var routes = s.routes || {};
    var rt = s.runtime || {};
    var diag = tel.diagnostics || {};
    var counters = routes.counters || {};
    var version = s.version || '—';
    setText('versionLabel', version);
    setText('footerVersion', version);
    setText('lastUpdated', fmtDateTime(s.time));
    var modePill = $('connBadge');
    if (s.dry_run) { modePill.className = 'pill pill-warn'; modePill.textContent = 'DRY RUN'; }
    else { modePill.className = 'pill pill-good'; modePill.textContent = 'LIVE 控制'; }

    var dryBanner = $('dryBanner');
    dryBanner.hidden = false;
    var dryMsg = s.dry_run
      ? 'dry_run 已开启：只接收遥测、计算 PID 并在 /status 显示待办，不会写入 RouterOS 路由。'
      : 'LIVE 模式：会按策略限速增删 RouterOS main 表的托管 /32 路由（带专属 comment）。';
    if (s.warming_up) dryMsg += ' 当前处于 warmup，尚未开始控制评估。';
    $('dryText').textContent = dryMsg;
    dryBanner.className = 'banner ' + (s.dry_run ? 'banner-info' : 'banner-good');

    var cf = num(pid.c_f_est);
    var target = num(pid.target_connections);
    var hard = num(pid.hard_limit_ests);
    setText('kpiCF', fmtNum(cf, 1));
    setText('kpiTarget', fmtNum(target, 0));
    setText('kpiHard', fmtNum(hard, 0));
    var diff = target - cf;
    setText('kpiHeadroom', (diff >= 0 ? '+' : '') + fmtNum(diff, 1));
    var prog = $('cfProgress');
    prog.max = hard > 0 ? hard : 1;
    prog.value = Math.max(0, Math.min(cf, prog.max));
    var heavy = pid.emergency || (hard > 0 && cf >= hard);
    var warn = !heavy && target > 0 && cf >= target;
    prog.className = 'meter' + (heavy ? ' meter-danger' : (warn ? ' meter-warn' : ''));
    var prev = state.history.length ? state.history[state.history.length - 1] : null;
    var trend = '—';
    if (prev) {
      var delta = cf - prev.cf;
      if (Math.abs(delta) < 0.5) trend = '● 平稳';
      else if (delta > 0) trend = '▲ +' + fmtNum(delta, 1);
      else trend = '▼ ' + fmtNum(delta, 1);
    }
    setText('cfTrend', trend);

    setText('kpiCutoff', fmtCE(pid.cutoff_bytes_per_conn_sec));
    setText('kpiU', fmtSigned(pid.u, 3));
    setText('kpiError', fmtSigned(pid.error, 3));
    setText('pidTarget', fmtNum(target, 0));
    setText('pidHard', fmtNum(hard, 0));
    setText('pidCF', fmtNum(cf, 1));
    setText('pidError', fmtSigned(pid.error, 4));
    setText('pidIntegral', fmtSigned(pid.integral, 4));
    setText('pidDerivative', fmtSigned(pid.derivative, 4));
    setText('pidU', fmtSigned(pid.u, 4));
    setText('pidCutoff', fmtCE(pid.cutoff_bytes_per_conn_sec));
    setPill('pidFresh', pid.fresh ? 'pill-good' : 'pill-bad', pid.fresh ? 'PID 数据新鲜' : 'PID 已冻结');
    setPill('pidEmergency', pid.emergency ? 'pill-bad' : 'pill-muted', pid.emergency ? '紧急保护已触发' : '紧急保护未触发');

    setText('kpiManaged', fmtNum(routes.valid_managed || 0, 0));
    setText('kpiMaxRoutes', fmtNum(rt.max_routes || 0, 0));
    setText('kpiExtra', fmtNum(routes.extra_on_f || 0, 0));
    setText('kpiPendingAdd', fmtNum((routes.pending_add || []).length, 0));
    setText('kpiPendingRemove', fmtNum((routes.pending_remove || []).length, 0));
    var syncOK = !!routes.last_sync_ok;
    setText('routeSyncTag', syncOK ? '同步正常' : '同步失败');
    setPill('routeSyncBadge', syncOK ? 'pill-good' : 'pill-bad', syncOK ? '同步正常' : '同步失败');
    setText('counterAdded', fmtNum(counters.added || 0, 0));
    setText('counterRemoved', fmtNum(counters.removed || 0, 0));
    setText('counterConflicts', fmtNum(counters.conflicts || 0, 0));
    setText('counterSatisfied', fmtNum(counters.already_satisfied_foreign || 0, 0));
    setText('counterErrors', fmtNum(counters.errors || 0, 0));

    var healthy = !!tel.healthy;
    setPill('healthBadge', healthy ? 'pill-good' : 'pill-bad', healthy ? '遥测健康' : '遥测降级');
    setText('kpiTelStatus', healthy ? '流遥测正常' : '遥测不健康');
    setText('telTag', healthy ? 'healthy' : 'degraded');
    setText('kpiLastRecord', fmtRelative(tel.last_record_at));
    setText('kpiActiveFlows', fmtNum(tel.active_flows || 0, 0));
    setText('kpiRecords', fmtNum(diag.data_records || 0, 0));

    renderRouteDetails(routes, rt);
    renderTelemetryDetails(tel, diag, rt);

    refreshIPs();
    state.history.push({ t: Date.now(), cf: cf, target: target, hard: hard });
    if (state.history.length > CHART_POINTS) state.history.shift();
    drawChart();
  }

  function renderRouteDetails(routes, rt) {
    var pending = $('pendingLists');
    pending.textContent = '';
    var adds = routes.pending_add || [];
    var removes = routes.pending_remove || [];
    if (!adds.length && !removes.length) pending.appendChild(make('span', 'muted', '当前没有待增 / 待删路由'));
    adds.forEach(function (ip) { pending.appendChild(make('span', 'chip chip-add', '+ ' + ip)); });
    removes.forEach(function (ip) { pending.appendChild(make('span', 'chip chip-remove', '− ' + ip)); });

    var anomalies = routes.anomalies || [];
    var al = $('anomaliesList');
    al.textContent = '';
    if (!anomalies.length) al.appendChild(make('span', 'muted', '无异常路由冲突'));
    anomalies.forEach(function (msg) { al.appendChild(make('div', 'alert-item', msg)); });

    var defs = routes.defaults || [];
    var body = $('defaultsBody');
    body.textContent = '';
    if (!defs.length) {
      var tr0 = document.createElement('tr');
      var td0 = make('td', 'empty-cell', '未读取到 main 表默认路由'); td0.colSpan = 4; tr0.appendChild(td0); body.appendChild(tr0);
    } else {
      defs.forEach(function (d) {
        var tr = document.createElement('tr');
        tr.appendChild(make('td', '', d.dst_address || '0.0.0.0/0'));
        tr.appendChild(make('td', '', d.gateway || '—'));
        tr.appendChild(make('td', '', d.distance != null && d.distance !== '' ? String(d.distance) : '—'));
        var st = d.disabled ? '禁用' : (d.active ? '生效' : '非活动');
        var td = make('td', ''); td.appendChild(make('span', 'badge ' + (d.disabled ? '' : (d.active ? 'badge-managed' : 'badge-eligible')), st)); tr.appendChild(td);
        body.appendChild(tr);
      });
    }
    var box = $('routeErrorBox');
    if (routes.last_error) { box.hidden = false; setText('routeErrorText', routes.last_error); }
    else { box.hidden = true; setText('routeErrorText', ''); }

    setText('runtimeFastGateway', rt.fast_gateway || '—');
    setText('runtimeRouteDistance', rt.route_distance != null ? String(rt.route_distance) : '—');
    setText('runtimeRouteComment', rt.route_comment || '—');
    setText('runtimeMaxRoutes', fmtNum(rt.max_routes || 0, 0));
    setText('runtimeTiming', fmtNum(rt.control_interval_seconds || 0, 0) + 's / ' + fmtNum(rt.window_seconds || 0, 0) + 's / ' + fmtNum(rt.warmup_seconds || 0, 0) + 's');
    setText('runtimeListen', rt.listen || '—');
    setText('runtimeFastInterfaceID', rt.fast_interface_id ? String(rt.fast_interface_id) : '未配置');
  }

  function renderTelemetryDetails(tel, diag, rt) {
    var reasonsBox = $('telemetryReasons');
    reasonsBox.textContent = '';
    var reasons = tel.reasons || [];
    if (tel.healthy && !reasons.length) {
      reasonsBox.appendChild(make('div', 'reason-item reason-ok', '遥测健康：流记录完整且新鲜，无未闭合的缺口窗口。'));
    } else if (!reasons.length) {
      reasonsBox.appendChild(make('div', 'reason-item', '遥测当前不可用。'));
    } else {
      reasons.forEach(function (r) { reasonsBox.appendChild(make('div', 'reason-item', r)); });
    }
    setText('diagRecords', fmtNum(diag.data_records || 0, 0));
    setText('diagIPv4', fmtNum(diag.ipv4_records || 0, 0));
    setText('diagCandidate', fmtNum(diag.candidate_records || 0, 0));
    setText('diagAccepted', fmtNum(diag.accepted_reports || 0, 0));
    setText('diagDuplicates', fmtNum(diag.duplicate_reports || 0, 0));
    setText('diagOutOfOrder', fmtNum(diag.out_of_order_reports || 0, 0));
    setText('diagRejectedTs', fmtNum(diag.rejected_timestamp_records || 0, 0));
    setText('diagSeqGaps', fmtNum(diag.sequence_gaps || 0, 0));
    setText('diagDupMsgs', fmtNum(diag.duplicate_messages || 0, 0));
    setText('diagDecodeErrors', fmtNum(diag.decode_errors || 0, 0));
    var slots = tel.slots || {};
    setText('diagSlotRaw', slots.configured ? fmtNum(slots.raw_total || 0, 0) : '未配置');
    setText('diagSlotGuard', slots.configured ? fmtNum(slots.guarded || 0, 0) : '未配置');
    setText('diagSlotFactor', slots.configured ? '×' + fmtNum(slots.safety_factor, 2) + ' +' + fmtNum(slots.guard_margin || 0, 0) + ' / ' + fmtNum(slots.fast_interface_id, 0) : '—');
    setText('diagSlotTCPEst', slots.configured ? fmtNum(slots.tcp_established || 0, 0) : '—');
    setText('diagSlotTCPClose', slots.configured ? fmtNum(slots.tcp_closing || 0, 0) : '—');
    setText('diagSlotTCPSyn', slots.configured ? fmtNum(slots.tcp_handshake_only || 0, 0) : '—');
    setText('diagSlotOtherProtos', slots.configured ? fmtNum(slots.udp || 0, 0) + ' / ' + fmtNum(slots.icmp || 0, 0) + ' / ' + fmtNum(slots.other || 0, 0) : '—');
  }

  function statusRank(r) {
    if (r.evict_pending) return 0;
    if (r.managed) return 5;
    if (r.extra_on_f) return 4;
    if (r.owned) return 4;
    if (r.eligible) return 3;
    if (num(r.active_connections) > 0) return 2;
    return 1;
  }
  function matchesFilter(r) {
    switch (state.filter) {
      case 'managed': return !!(r.managed || r.owned);
      case 'eligible': return !!r.eligible;
      case 'active': return num(r.active_connections) > 0;
      case 'pending': return !!r.evict_pending;
      case 'unmanaged': return !(r.managed || r.owned);
      default: return true;
    }
  }
  function compareIP(a, b) { return String(a).localeCompare(String(b), 'en', { numeric: true }); }
  function compareRows(a, b) {
    var key = state.sortKey;
    var dir = state.sortDir === 'asc' ? 1 : -1;
    var va, vb, c = 0;
    if (key === 'ip') { c = compareIP(a.ip, b.ip); }
    else if (key === 'status') { c = statusRank(a) - statusRank(b); }
    else if (key === 'last_active_at') {
      var da = parseDate(a.last_active_at); var db = parseDate(b.last_active_at);
      c = (da ? da.getTime() : 0) - (db ? db.getTime() : 0);
    } else {
      va = num(a[key]); vb = num(b[key]); c = va - vb;
    }
    if (c === 0) return compareIP(a.ip, b.ip);
    return c * dir;
  }
  function badgesFor(r) {
    var out = [];
    if (r.managed) out.push(['托管', 'badge-managed']);
    else if (r.owned) out.push(['已装路由', 'badge-owned']);
    if (r.extra_on_f) out.push(['外部走 F', 'badge-extra']);
    if (r.evict_pending) out.push(['待淘汰', 'badge-pending']);
    var pTicks = state.status && state.status.runtime ? num(state.status.runtime.promote_ticks) : 0;
    var eTicks = state.status && state.status.runtime ? num(state.status.runtime.evict_ticks) : 0;
    if (num(r.promote_streak) > 0 && !r.managed) out.push(['连升 ' + r.promote_streak + (pTicks > 0 ? '/' + pTicks : ''), 'badge-eligible']);
    if (num(r.evict_streak) > 0) out.push(['淘汰观察 ' + r.evict_streak + (eTicks > 0 ? '/' + eTicks : ''), 'badge-streak']);
    if (r.eligible && !r.managed) out.push(['候选', 'badge-eligible']);
    if (!out.length) out.push([num(r.active_connections) > 0 ? '活跃观察' : '空闲', '']);
    return out;
  }
  function renderTable() {
    var tbody = $('ipTableBody');
    if (!tbody) return;
    var rows = Array.isArray(state.ips) ? state.ips : [];
    tbody.textContent = '';
    if (!rows.length) {
      var tr = document.createElement('tr');
      var td = make('td', 'empty-cell', state.totalIPs ? '没有符合当前搜索 / 筛选条件的目标 IP。' : '还没有可统计的目标 IP。请确认 RouterOS Traffic Flow 已指向本机 UDP 2055，导出模板含必要字段，且已有经过 WAN 的流量。');
      td.colSpan = 7; tr.appendChild(td); tbody.appendChild(tr);
    } else {
      rows.forEach(function (r) {
        var tr = document.createElement('tr');
        tr.appendChild(make('td', 'ip-cell', r.ip || '—'));
        tr.appendChild(make('td', 'num', fmtBytes(r.window_bytes, 2)));
        tr.appendChild(make('td', 'num', fmtRate(r.throughput_bps)));
        tr.appendChild(make('td', 'num ce-cell', fmtCE(r.efficiency_bytes_per_conn_sec)));
        tr.appendChild(make('td', 'num', fmtNum(r.active_connections, 1)));
        tr.appendChild(make('td', 'num', fmtConnSec(r.connection_seconds)));
        var stateTd = document.createElement('td');
        var wrap = make('div', 'badge-list');
        badgesFor(r).forEach(function (b) { wrap.appendChild(make('span', 'badge ' + b[1], b[0])); });
        stateTd.appendChild(wrap); tr.appendChild(stateTd);
        tbody.appendChild(tr);
      });
    }
    var total = state.total || 0;
    var totalIPs = state.totalIPs || 0;
    var page = state.page || 1;
    var totalPages = state.totalPages || 1;
    var start = total ? (page - 1) * state.pageSize + 1 : 0;
    var end = start + rows.length - 1;
    var summary = '共 ' + totalIPs + ' 个目标';
    if (total !== totalIPs) summary = '筛选出 ' + total + ' / ' + totalIPs + ' 个目标';
    if (total) summary += '，显示第 ' + start + '–' + end + ' 条';
    summary += '（服务端分页）';
    setText('tableSummary', summary);
    setText('pageInfo', '第 ' + page + ' / ' + totalPages + ' 页');
    $('prevPage').disabled = page <= 1;
    $('nextPage').disabled = page >= totalPages;
    document.querySelectorAll('.sort-btn').forEach(function (btn) {
      var active = btn.getAttribute('data-sort') === state.sortKey;
      btn.setAttribute('data-active', active ? 'true' : 'false');
      var ind = btn.querySelector('.sort-ind');
      if (ind) ind.textContent = active ? (state.sortDir === 'asc' ? '▲' : '▼') : '↕';
    });
  }

  // Summary arrives over SSE; IP rows are fetched separately for only the
  // visible page. This keeps each push tiny even with tens of thousands of IPs.
  function refreshIPs() {
    var seq = ++state.ipsSeq;
    var params = new URLSearchParams();
    params.set('page', String(state.page));
    params.set('page_size', String(state.pageSize));
    params.set('sort', state.sortKey);
    params.set('order', state.sortDir);
    params.set('filter', state.filter);
    params.set('search', state.search);
    fetch('/ips?' + params.toString(), { cache: 'no-store' })
      .then(function (res) { if (!res.ok) throw new Error('HTTP ' + res.status); return res.json(); })
      .then(function (payload) {
        if (seq !== state.ipsSeq) return;
        state.ips = Array.isArray(payload.items) ? payload.items : [];
        state.total = num(payload.total);
        state.totalIPs = num(payload.total_ips);
        state.totalPages = Math.max(1, num(payload.total_pages));
        state.page = Math.max(1, num(payload.page));
        renderTable();
      })
      .catch(function (err) { if (seq === state.ipsSeq) setText('tableSummary', 'IP 明细分页加载失败：' + ((err && err.message) ? err.message : String(err))); });
  }
  function queueIPRefresh(delay) {
    if (state.searchTimer) clearTimeout(state.searchTimer);
    state.searchTimer = setTimeout(function () { state.searchTimer = null; refreshIPs(); }, delay);
  }
  function drawChart() {
    var canvas = $('connChart');
    if (!canvas) return;
    var rect = canvas.getBoundingClientRect();
    var width = Math.max(280, rect.width || 600);
    var height = Math.max(220, rect.height || 250);
    var dpr = window.devicePixelRatio || 1;
    if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
    }
    var ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    var hist = state.history;
    var colorText = cssVar('--muted') || '#8199b4';
    var colorGrid = cssVar('--border') || 'rgba(143,181,221,.17)';
    var colorAccent = cssVar('--accent') || '#4de2c5';
    var colorTarget = cssVar('--warn') || '#f4b860';
    var colorHard = cssVar('--danger') || '#ff6b7a';
    var colorSurface = cssVar('--surface-2') || 'rgba(24,42,67,.72)';
    var padL = 54, padR = 18, padT = 18, padB = 28;
    var plotW = width - padL - padR, plotH = height - padT - padB;
    ctx.font = '11px ' + (cssVar('--sans') || 'sans-serif');
    if (!hist.length) {
      ctx.fillStyle = colorText; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
      ctx.fillText('等待 /status 采样…', width / 2, height / 2);
      setText('chartRange', '—'); setText('chartNow', '—');
      return;
    }
    var last = hist[hist.length - 1];
    var maxVal = Math.max(last.hard || 0, last.target || 0, 10);
    hist.forEach(function (p) { if (p.cf > maxVal) maxVal = p.cf; });
    maxVal = niceCeil(maxVal * 1.08);
    function yOf(v) { return padT + plotH - (Math.max(0, Math.min(v, maxVal)) / maxVal) * plotH; }
    ctx.lineWidth = 1;
    ctx.strokeStyle = colorGrid;
    ctx.fillStyle = colorText;
    ctx.textAlign = 'right'; ctx.textBaseline = 'middle';
    var ticks = 4;
    for (var i = 0; i <= ticks; i++) {
      var val = maxVal * i / ticks;
      var y = yOf(val);
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(width - padR, y); ctx.stroke();
      ctx.fillText(fmtNum(val, 0), padL - 8, y);
    }
    function hline(value, color, label) {
      if (!(value > 0) || value > maxVal) return;
      var y = yOf(value);
      ctx.save(); ctx.strokeStyle = color; ctx.setLineDash([5, 5]); ctx.lineWidth = 1.2;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(width - padR, y); ctx.stroke(); ctx.restore();
      ctx.fillStyle = color; ctx.textAlign = 'right'; ctx.textBaseline = 'bottom';
      ctx.fillText(label + ' ' + fmtNum(value, 0), width - padR - 4, y - 3);
    }
    hline(last.target, colorTarget, '目标');
    hline(last.hard, colorHard, '硬保护');
    var t0 = hist[0].t, t1 = last.t;
    var span = Math.max(1, t1 - t0);
    function xOf(p, idx) {
      if (hist.length === 1) return padL + plotW;
      return padL + ((p.t - t0) / span) * plotW;
    }
    ctx.beginPath();
    hist.forEach(function (p, idx) { var x = xOf(p, idx), y = yOf(p.cf); if (idx === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); });
    ctx.strokeStyle = colorAccent; ctx.lineWidth = 2.2; ctx.lineJoin = 'round'; ctx.lineCap = 'round'; ctx.stroke();
    var lastX = xOf(last, hist.length - 1), lastY = yOf(last.cf);
    ctx.lineTo(lastX, padT + plotH); ctx.lineTo(xOf(hist[0], 0), padT + plotH); ctx.closePath();
    ctx.save(); ctx.globalAlpha = 0.12; ctx.fillStyle = colorAccent; ctx.fill(); ctx.restore();
    if (hist.length <= 40) {
      ctx.fillStyle = colorAccent;
      hist.forEach(function (p, idx) { var x = xOf(p, idx), y = yOf(p.cf); ctx.beginPath(); ctx.arc(x, y, 2.4, 0, Math.PI * 2); ctx.fill(); });
    }
    ctx.beginPath(); ctx.arc(lastX, lastY, 4, 0, Math.PI * 2); ctx.fillStyle = colorAccent; ctx.fill();
    ctx.beginPath(); ctx.arc(lastX, lastY, 2, 0, Math.PI * 2); ctx.fillStyle = colorSurface; ctx.fill();
    ctx.fillStyle = colorText; ctx.textBaseline = 'top';
    var firstD = new Date(hist[0].t), lastD = new Date(last.t);
    ctx.textAlign = 'left'; ctx.fillText(hist.length > 1 ? fmtClock(firstD) : '', padL, height - padB + 8);
    ctx.textAlign = 'right'; ctx.fillText(fmtClock(lastD), width - padR, height - padB + 8);
    setText('chartRange', '显示 ' + hist.length + ' 个采样点');
    setText('chartNow', '最新 C_F_est=' + fmtNum(last.cf, 1) + ' / 目标 ' + fmtNum(last.target, 0) + ' / 硬保护 ' + fmtNum(last.hard, 0));
  }
  function niceCeil(v) {
    if (!(v > 0)) return 10;
    var exp = Math.floor(Math.log10(v));
    var base = Math.pow(10, exp);
    var f = v / base;
    var step = f <= 1 ? 1 : (f <= 2 ? 2 : (f <= 5 ? 5 : 10));
    return step * base;
  }

  function acceptStatus(s) {
    if (!s || typeof s !== 'object') throw new Error('响应不是合法 JSON 对象');
    state.status = s;
    $('offlineBanner').hidden = true;
    renderStatus(s);
  }
  function showStreamError(text) {
    $('offlineBanner').hidden = false;
    $('offlineText').textContent = text;
  }
  function fetchStatus() {
    if (state.loading) return;
    state.loading = true;
    var ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var tid = ctl ? setTimeout(function () { ctl.abort(); }, 8000) : null;
    fetch('/status', { cache: 'no-store', signal: ctl ? ctl.signal : undefined })
      .then(function (res) {
        if (!res.ok) throw new Error('HTTP ' + res.status);
        return res.json();
      })
      .then(function (s) {
        acceptStatus(s);
        if (state.fallback) setPill('sseBadge', 'pill-info', '轮询 5s');
      })
      .catch(function (err) {
        if (!state.sseOpen) {
          showStreamError('拉取 /status 失败：' + ((err && err.message) ? err.message : String(err)));
        }
      })
      .then(function () {
        state.loading = false;
        if (tid) clearTimeout(tid);
      });
  }

  function startFallbackPolling() {
    state.fallback = true;
    setPill('sseBadge', 'pill-info', '轮询 5s');
    fetchStatus();
    if (!state.timer) state.timer = setInterval(fetchStatus, 5000);
  }
  function connectEvents() {
    if (typeof window.EventSource === 'undefined') { startFallbackPolling(); return; }
    var es;
    try { es = new window.EventSource('/events'); } catch (e) { startFallbackPolling(); return; }
    es.onopen = function () {
      state.sseOpen = true;
      state.fallback = false;
      if (state.timer) { clearInterval(state.timer); state.timer = null; }
      setPill('sseBadge', 'pill-good', 'SSE 实时推送');
      $('offlineBanner').hidden = true;
    };
    es.addEventListener('status', function (ev) {
      try { acceptStatus(JSON.parse(ev.data)); }
      catch (err) { showStreamError('SSE 状态解析失败：' + ((err && err.message) ? err.message : String(err))); }
    });
    es.onerror = function () {
      state.sseOpen = false;
      setPill('sseBadge', 'pill-warn', 'SSE 重连中…');
      showStreamError('SSE 推送连接中断，浏览器会自动重连；也可以点击“立即刷新”手动拉取。');
    };
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute('data-theme', theme);
    var btn = $('themeBtn');
    if (btn) { btn.textContent = theme === 'dark' ? '☀' : '☾'; btn.setAttribute('title', theme === 'dark' ? '切换为浅色主题' : '切换为深色主题'); }
    try { localStorage.setItem('rosflowd-theme', theme); } catch (e) { /* storage disabled */ }
    drawChart();
  }

  function wireEvents() {
    $('refreshBtn').addEventListener('click', fetchStatus);
    $('themeBtn').addEventListener('click', function () {
      var cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
      applyTheme(cur === 'dark' ? 'light' : 'dark');
    });
    document.querySelectorAll('.sort-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var key = btn.getAttribute('data-sort');
        if (state.sortKey === key) state.sortDir = state.sortDir === 'asc' ? 'desc' : 'asc';
        else { state.sortKey = key; state.sortDir = key === 'ip' ? 'asc' : 'desc'; }
        state.page = 1; refreshIPs();
      });
    });
    $('ipSearch').addEventListener('input', function (e) { state.search = e.target.value || ''; state.page = 1; queueIPRefresh(160); });
    $('ipFilter').addEventListener('change', function (e) { state.filter = e.target.value || 'all'; state.page = 1; refreshIPs(); });
    $('pageSize').addEventListener('change', function (e) { state.pageSize = Number(e.target.value) || 50; state.page = 1; refreshIPs(); });
    $('clearFilters').addEventListener('click', function () {
      state.search = ''; state.filter = 'all'; state.page = 1; state.sortKey = 'efficiency_bytes_per_conn_sec'; state.sortDir = 'desc';
      $('ipSearch').value = ''; $('ipFilter').value = 'all'; refreshIPs();
    });
    $('prevPage').addEventListener('click', function () { if (state.page > 1) { state.page--; refreshIPs(); } });
    $('nextPage').addEventListener('click', function () { if (state.page < state.totalPages) { state.page++; refreshIPs(); } });
    var resizeRaf = null;
    window.addEventListener('resize', function () {
      if (resizeRaf) cancelAnimationFrame(resizeRaf);
      resizeRaf = requestAnimationFrame(drawChart);
    });
  }

  function init() {
    var saved = null;
    try { saved = localStorage.getItem('rosflowd-theme'); } catch (e) { /* ignore */ }
    if (saved !== 'light' && saved !== 'dark') {
      saved = (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) ? 'light' : 'dark';
    }
    document.documentElement.setAttribute('data-theme', saved);
    $('themeBtn').textContent = saved === 'dark' ? '☀' : '☾';
    wireEvents();
    fetchStatus();
    connectEvents();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
