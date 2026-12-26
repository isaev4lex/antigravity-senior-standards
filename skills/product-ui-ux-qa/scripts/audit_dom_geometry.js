// Universal DOM Geometry, Cross-Engine Physics, Proportion & Interactive UX Auditor (1440px + 390px).
(() => {
const MODAL_SEL = "dialog, [role='dialog'], [role='alertdialog'], [aria-modal='true'], .modal, .drawer, [data-modal], [data-drawer], .bottom-sheet";
const MENU_ROOT_SEL = "[role='menu'], .dropdown-menu, .submenu, .sub-menu, [data-dropdown-menu], [data-submenu]";
const MENU_SEL = `${MENU_ROOT_SEL}, .account-dropdown, .user-dropdown, header details[open] > :not(summary), nav details[open] > :not(summary)`;
const TAB_GRP_SEL = "[role='tablist'], .tabs, .seg, .segmented, .filter-tabs, .segmented-control, .page-nav";
const KPI_SEL = ".kpi, .kpi-card, .stat-card, .metric-card, .summary-card, [data-kpi], [data-stat-card]";
const TEXT_IN_SEL = "input:not([type='hidden']):not([type='checkbox']):not([type='radio'])";
const ACT_SEL = "button, a[href], input:not([type='hidden']), [role='button'], [role='tab']";
const SHORT_LBL_RE = /^(?:birth\s+|dob\s+|expiry\s+|start\s+|end\s+|unit\s+|hourly\s+|total\s+)?(?:height|weight|age|zip(?:\s*code)?|postal(?:\s*code)?|cvv|cvc|otp|pin|price|rate|amount|fee|qty|quantity|port|day|month|year)(?:\s*\([^)]{1,12}\))?\s*\*?$/i;
const SEARCH_HINT_RE = /^(?:search|filter)\b|\bsearch[-_ ]?(?:bar|box|input|field|query)\b|\u043f\u043e\u0438\u0441\u043a|\u05d7\u05d9\u05e4\u05d5\u05e9/i;
const ATOMIC_BOX = new Set(["svg", "img", "video", "canvas", "picture", "audio", "input", "progress", "meter", "hr", "br"]);
const SKIP_VCLIP = new Set([...ATOMIC_BOX, "iframe", "textarea", "select"]);
const { max, min, abs, round: rnd } = Math, gcs = getComputedStyle, isEl = (n) => n instanceof HTMLElement;
const qsa = (root, sel) => Array.from(root.querySelectorAll(sel)), qsaDoc = (sel) => document.querySelectorAll(sel);
const rectOf = (n) => n.getBoundingClientRect(), attr = (n, k) => n.getAttribute(k) || "", num = (v) => parseFloat(v || "0") || 0;
const txtOf = (n) => (n.innerText || n.textContent || "").replace(/\s+/g, " ").trim();
const vis = (n) => isEl(n) && DomGeometryAuditor._isVisible(n), desc = (n) => DomGeometryAuditor._describe(n);

class DomGeometryAuditor {
  static run(options = {}) {
    const A = DomGeometryAuditor, vw = window.innerWidth, vh = window.innerHeight, isMobile = vw <= 640;
    const scrollHeight = rnd(max(document.documentElement.scrollHeight || 0, document.body ? document.body.scrollHeight : 0, vh));
    const minTgt = Number(options.minTargetPx) || (isMobile ? 40 : 32);
    const maxInset = Number(options.maxInsetDeltaPx) || 2.0, maxDrift = Number(options.maxHeaderCenterDriftPx) || 6.0;
    const b = {
      clip: [], tiny: [], asym: [], offVp: [], offHdr: [], unhiTab: [], wrapSeg: [], iosZoom: [], wideTbl: [],
      rawTa: [], enums: [], orphOut: [], kpi: [], sqz: [], pwa: [], orphBtn: [], ovCtrl: [], ovBtn: [],
      divLbl: [], ovMenu: [], deadRow: [], media: [], occl: [], fonts: [], radii: {},
    };
    const nativeSelects = qsa(document, "select").filter((el) => vis(el) && !el.dataset.nativeSelectAllowed).map(desc);
    const vvW = window.visualViewport && window.visualViewport.width > 0 ? window.visualViewport.width : vw;
    const scrW = isMobile && window.screen && window.screen.width >= 320 && window.screen.width <= 640 ? window.screen.width : vw;
    const effVw = isMobile ? rnd(min(vw, vvW, scrW)) : vw;
    const pageHorizontalOverflowPx = max(0, rnd(max(document.documentElement.scrollWidth || 0, vw) - effVw));

    A._scanVisibleElements(effVw, isMobile, minTgt, maxInset, b);
    A._auditHeaderSymmetry(b.offHdr, b.orphOut, maxDrift);
    A._auditTabsAndSegments(isMobile, b.unhiTab, b.wrapSeg);
    A._auditKpiComprehension(b.kpi);
    A._auditDesktopProportions(vw, isMobile, b.sqz);
    A._auditDesktopMobilePrompts(vw, isMobile, b.pwa);
    A._auditFormActionBalance(b.orphBtn);
    A._auditFormControlPsychology(vw, isMobile, b.ovCtrl, b.ovBtn, b.divLbl);
    A._auditInteractionErgonomics(vw, vh, options, b.ovMenu, b.deadRow);
    A._auditOverlayOcclusion(vw, vh, b.occl);
    A._auditSiblingContentCollisions(b.occl);
    const fontSummary = A._auditFonts(b.fonts);

    return {
      viewport: { width: vw, height: vh, scrollHeight, dpr: window.devicePixelRatio, isMobile }, fontSummary, pageHorizontalOverflowPx,
      nativeSelectCount: nativeSelects.length, clippedCount: b.clip.length, offViewportCount: b.offVp.length,
      tinyTargetCount: b.tiny.length, asymmetricInsetCount: b.asym.length, offCenterHeaderCount: b.offHdr.length,
      orphanedSignOutCount: b.orphOut.length, unhighlightedTabGroupCount: b.unhiTab.length,
      wrappedSegmentedControlCount: b.wrapSeg.length, iosZoomInputCount: b.iosZoom.length,
      unadaptedWideTableCount: b.wideTbl.length, rawListTextareaCount: b.rawTa.length, enumLeakCount: b.enums.length,
      unexplainedKpiCardCount: b.kpi.length, squeezedWorkspaceCount: b.sqz.length,
      desktopMobilePromptLeakCount: b.pwa.length, orphanedButtonRowCount: b.orphBtn.length,
      oversizedFormControlCount: b.ovCtrl.length, oversizedActionButtonCount: b.ovBtn.length,
      divorcedLabelHintCount: b.divLbl.length, openTransientOverlayCount: b.ovMenu.length,
      deadZoneMenuRowCount: b.deadRow.length, brokenMediaCount: b.media.length,
      fixedOverlayOcclusionCount: b.occl.length, failedFontCount: b.fonts.length,
      surfaceRadii: b.radii, nativeSelects, clipped: b.clip.slice(0, 20), offViewport: b.offVp.slice(0, 20),
      tinyTargets: b.tiny.slice(0, 20), asymmetricInsets: b.asym.slice(0, 20), offCenterHeaders: b.offHdr,
      orphanedSignOutHeaders: b.orphOut, unhighlightedTabGroups: b.unhiTab, wrappedSegmentedControls: b.wrapSeg,
      iosZoomInputs: b.iosZoom, unadaptedWideTables: b.wideTbl, rawListTextareas: b.rawTa, enumLeaks: b.enums,
      unexplainedKpiCards: b.kpi, squeezedWorkspaces: b.sqz, desktopMobilePromptLeaks: b.pwa,
      orphanedButtonRows: b.orphBtn, oversizedFormControls: b.ovCtrl.slice(0, 25),
      oversizedActionButtons: b.ovBtn.slice(0, 20), divorcedLabelHints: b.divLbl.slice(0, 25),
      openTransientOverlays: b.ovMenu.slice(0, 15), deadZoneMenuRows: b.deadRow.slice(0, 20),
      brokenMedia: b.media.slice(0, 20), fixedOverlayOcclusions: b.occl.slice(0, 20), failedFonts: b.fonts,
    };
  }

  static _scanVisibleElements(vw, isMobile, minTgt, maxInset, b) {
    const A = DomGeometryAuditor, enumRe = /^[a-d]\s*[-:]\s+[A-Za-z]/;
    const surfSel = `${MODAL_SEL}, [role='listbox'], [role='menu'], [role='tooltip'], [role='alert'], .popover, .toast, .notification, .card, .dropdown`;
    const rawHintRe = /\b(?:one\s+per\s+line|per\s+line|targets?|hosts?|domains?|cidrs?|ips?|allowlist|whitelist)\b/i;
    for (const el of qsaDoc("*")) {
      if (!isEl(el)) continue;
      const tag = el.tagName.toLowerCase();
      if (tag === "img" && !el.dataset.brokenMediaAllowed && el.complete && el.naturalWidth === 0) {
        const rs = el.getAttribute("src"), ss = el.getAttribute("srcset");
        if (((rs && rs.trim()) || (ss && ss.trim()) || (rs === null && el.currentSrc)) && attr(el, "width") !== "0" && attr(el, "height") !== "0" && !el.closest("[hidden], [aria-hidden='true'], [inert], template") && !A._isStyleHidden(el) && (!el.parentElement || vis(el.parentElement))) {
          b.media.push({ element: desc(el), src: (el.currentSrc || rs || "").slice(0, 80) });
        }
      }
      if (!vis(el)) continue;
      const st = gcs(el), r = rectOf(el);
      if (tag === "video" && !el.dataset.brokenMediaAllowed && (el.error || (!el.srcObject && ((el.networkState === 3 && Boolean(attr(el, "src").trim() || el.querySelector("source[src]"))) || (el.readyState >= 1 && el.videoWidth === 0 && Boolean(el.currentSrc || attr(el, "src").trim())))))) {
        b.media.push({ element: desc(el), errorCode: el.error ? el.error.code : el.networkState });
      }
      A._auditElementClipping(el, tag, st, r, b.clip);
      if ((r.right > vw + 1 || r.left < -1) && !A._hasHorizontalScrollAncestor(el, vw)) {
        b.offVp.push({ element: desc(el), left: rnd(r.left * 10) / 10, right: rnd(r.right * 10) / 10, viewportWidth: vw });
      }
      const inlLink = tag === "a" && st.display === "inline";
      const wrapLbl = tag === "input" && (attr(el, "type") === "checkbox" || attr(el, "type") === "radio") ? el.closest("label") : null;
      const lr = wrapLbl ? rectOf(wrapLbl) : null, byLbl = Boolean(lr && lr.width >= minTgt && lr.height >= minTgt);
      if (!inlLink && !byLbl && !el.disabled && el.matches(`${ACT_SEL}, [role='option'], [role='switch']`) && (r.width < minTgt || r.height < minTgt)) {
        b.tiny.push({ element: desc(el), width: rnd(r.width * 10) / 10, height: rnd(r.height * 10) / 10 });
      }
      if (isMobile && (tag === "input" || tag === "textarea") && attr(el, "type") !== "hidden") {
        const fs = parseFloat(st.fontSize || "16");
        if (fs < 16) b.iosZoom.push({ element: desc(el), fontSizePx: fs });
      }
      if (isMobile && tag === "table") {
        const cols = el.querySelectorAll("thead th").length;
        if (cols >= 4 && el.scrollWidth > vw * 1.12) b.wideTbl.push({ element: desc(el), columns: cols, scrollWidth: rnd(el.scrollWidth), viewportWidth: vw });
      }
      if (el.matches(surfSel)) {
        const rad = st.borderRadius || "0px";
        if (!b.radii[rad]) b.radii[rad] = [];
        if (b.radii[rad].length < 8) b.radii[rad].push(desc(el));
      }
      if (tag === "textarea" && !el.dataset.rawTextareaAllowed) {
        const meta = `${el.id} ${el.name} ${el.placeholder} ${attr(el, "aria-label")}`, val = (el.value || "").trim();
        if (rawHintRe.test(meta) || (/^\S+\.\S+\n\S+/m.test(val) && !/\s/.test(val.split("\n")[0]))) b.rawTa.push({ element: desc(el), meta: meta.trim().slice(0, 80) });
      }
      if (el.children.length === 0) {
        const t = (el.textContent || "").trim();
        if (t.length > 3 && t.length < 40 && enumRe.test(t)) b.enums.push({ element: desc(el), text: t });
      }
      if (el.matches("button, [role='button']") && el.children.length === 1 && el.firstElementChild && el.firstElementChild.tagName.toLowerCase() === "svg") {
        const cr = rectOf(el.firstElementChild);
        if (cr.width > 0 && cr.height > 0) {
          const tg = cr.top - r.top, bg = r.bottom - cr.bottom, lg = cr.left - r.left, rg = r.right - cr.right;
          if (abs(tg - bg) > maxInset || abs(lg - rg) > maxInset) {
            b.asym.push({ element: desc(el), insets: { top: rnd(tg * 10) / 10, bottom: rnd(bg * 10) / 10, left: rnd(lg * 10) / 10, right: rnd(rg * 10) / 10 } });
          }
        }
      }
    }
  }

  static _auditElementClipping(el, tag, st, r, clipOut) {
    const srOnly = (r.width <= 4 && r.height <= 4) || st.clip === "rect(0px, 0px, 0px, 0px)" || st.clipPath === "inset(50%)";
    const ox = st.overflowX || st.overflow || "", oy = st.overflowY || st.overflow || "", ell = st.textOverflow === "ellipsis";
    const noEll = el.matches("button, [role='tab'], .kpi-value, [class*='kpi-val']") ||
      Boolean(el.closest(KPI_SEL) && (parseFloat(st.fontSize || "14") >= 18 || el.matches("strong, b, h2, h3, [class*='value']")));
    if (!srOnly && (ox === "hidden" || ox === "clip") && !el.dataset.ellipsisAllowed && el.clientWidth > 0 && (!ell || noEll) && el.scrollWidth > el.clientWidth + (ell ? 3 : 2)) {
      clipOut.push({ element: desc(el), reason: ell ? "ellipsis-truncated-control" : "horizontal-text-clipped", text: txtOf(el).slice(0, 80), clientWidth: rnd(el.clientWidth), scrollWidth: rnd(el.scrollWidth) });
    }
    if (tag === "button" && !el.dataset.nativeAppearanceAllowed) {
      const app = String(st.appearance || st.webkitAppearance || "").toLowerCase();
      if (app && app !== "none" && String(st.webkitAppearance || "").toLowerCase() !== "none") {
        const disp = String(st.display || ""), fdir = String(st.flexDirection || "");
        const visKids = Array.from(el.children).filter(vis), tops = visKids.map((c) => rectOf(c).top);
        const span = tops.length >= 2 ? max(...tops) - min(...tops) : 0;
        const lh = num(st.lineHeight) || (parseFloat(st.fontSize || "14") || 14) * 1.35, vPad = num(st.paddingTop) + num(st.paddingBottom);
        if ((visKids.length >= 2 && (span >= 12 || (disp.includes("flex") && fdir.startsWith("column") && r.height >= 52))) || (r.height >= 64 && (span >= 18 || r.height > lh * 2.3 + vPad))) {
          clipOut.push({ element: desc(el), reason: "webkit-multiline-button-missing-appearance-none", heightPx: rnd(r.height) });
        }
      }
    }
    const isModal = el.matches(MODAL_SEL) || (Boolean(el.closest(MODAL_SEL)) && el.matches("[id*='modal-body'], [class*='modal-body'], [id*='drawer-body'], [class*='drawer-body'], [id*='sheet-body'], [class*='sheet-body']"));
    if (isModal && (oy === "hidden" || oy === "clip")) {
      const descEls = qsa(el, "*").filter(vis);
      const over = (el.clientHeight > 0 && el.scrollHeight > el.clientHeight + 6) || descEls.some((d) => rectOf(d).bottom > r.bottom + 6);
      if (over && !descEls.some((d) => { const doy = gcs(d).overflowY || gcs(d).overflow || ""; return (doy === "auto" || doy === "scroll") && d.clientHeight >= 96 && d.scrollHeight > d.clientHeight + 4; })) {
        clipOut.push({ element: desc(el), reason: "unscrollable-modal-scroll-trap", scrollHeight: rnd(el.scrollHeight), clientHeight: rnd(el.clientHeight) });
      }
    } else if (!srOnly && (oy === "hidden" || oy === "clip") && !el.dataset.verticalClipAllowed && el !== document.body && el !== document.documentElement && !SKIP_VCLIP.has(tag)) {
      const clamp = parseInt(st.webkitLineClamp || "0", 10);
      const okClamp = clamp >= 1 && !el.matches("button, [role='button'], [role='tab'], [role='option'], input, select, .card, article, section") && el.querySelectorAll("button, a[href], input, [role='button']").length === 0;
      if (!okClamp) {
        if (el.clientHeight > 0 && el.scrollHeight > el.clientHeight + 3) clipOut.push({ element: desc(el), reason: "vertical-text-clipped", clientHeight: rnd(el.clientHeight), scrollHeight: rnd(el.scrollHeight), text: txtOf(el).slice(0, 70) });
        for (const ch of el.children) {
          if (!vis(ch) || ["absolute", "fixed"].includes(gcs(ch).position)) continue;
          const cr = rectOf(ch);
          if (cr.bottom > r.bottom + 2 || cr.top < r.top - 2) { clipOut.push({ element: desc(el), child: desc(ch), reason: "child-sliced-by-overflow-hidden" }); break; }
        }
      }
    }
    if ((oy === "auto" || oy === "scroll") && !el.dataset.compactScrollAllowed && tag !== "textarea" && tag !== "select" && el.scrollHeight > 180 && el.clientHeight > 0 && el.clientHeight < 88) {
      clipOut.push({ element: desc(el), reason: "crushed-scroll-container", clientHeight: rnd(el.clientHeight), scrollHeight: rnd(el.scrollHeight) });
    }
  }

  static _auditInteractionErgonomics(vw, vh, opts, ovOut, dzOut) {
    const seenP = new Set(), cands = qsa(document, MENU_SEL);
    try { cands.push(...qsaDoc("[popover]:popover-open")); } catch (_e) {}
    for (const hdr of qsaDoc("header, nav, [role='banner'], .topbar, .navbar")) {
      if (!vis(hdr)) continue;
      const hr = rectOf(hdr);
      for (const trig of hdr.querySelectorAll("[aria-expanded='true']")) {
        if (!vis(trig)) continue;
        const cid = attr(trig, "aria-controls").trim(), lnk = cid ? document.getElementById(cid) : null;
        if (isEl(lnk)) cands.push(lnk);
        else if (isEl(trig.nextElementSibling)) cands.push(trig.nextElementSibling);
      }
      if (hr.height <= 110) {
        for (const box of hdr.querySelectorAll("div, ul, section")) {
          if (!vis(box)) continue;
          const bs = gcs(box), br = rectOf(box);
          if ((bs.position !== "absolute" && bs.position !== "fixed") || br.bottom <= hr.bottom + 24 || br.width < 100 || br.width > 400) continue;
          const tops = qsa(box, "a[href], button, [role='menuitem']").filter(vis).map((a) => rectOf(a).top);
          if (tops.length >= 3 && max(...tops) - min(...tops) >= 44) cands.push(box);
        }
      }
    }
    if (!opts.allowOpenMenu) {
      for (const p of cands) {
        if (!vis(p) || seenP.has(p) || p.dataset.persistentMenuAllowed || p.matches(MODAL_SEL) || p.closest(MODAL_SEL) || p.closest("[aria-hidden='true'], [inert]")) continue;
        const ps = gcs(p), pr = rectOf(p);
        if (ps.pointerEvents === "none" || pr.right <= 4 || pr.left >= vw - 4 || pr.bottom <= 4 || pr.top >= vh - 4) continue;
        let op = 1;
        for (let cur = p; isEl(cur); cur = cur.parentElement) op *= Number(gcs(cur).opacity || "1");
        if (op < 0.12) continue;
        let pop = false;
        try { pop = p.matches(":popover-open"); } catch (_e) {}
        const flt = ps.position === "absolute" || ps.position === "fixed" || pop;
        if (!flt) {
          if (p.closest("aside, [class*='sidebar'], [class*='sidenav'], [class*='side-nav'], [class*='docs-nav'], [role='tree']")) continue;
          const navEl = p.closest("nav");
          if (navEl && !navEl.closest("header, .topbar, .navbar") && vw >= 768) {
            const nr = rectOf(navEl);
            if (nr.width <= 380 && nr.height >= vh * 0.45) continue;
          }
        }
        if ((flt || pop || p.matches(MENU_ROOT_SEL)) && pr.width >= 96 && pr.width <= vw * 0.88 && pr.height >= 44) {
          seenP.add(p);
          ovOut.push({ element: desc(p), widthPx: rnd(pr.width), heightPx: rnd(pr.height), reason: "open-transient-menu" });
        }
      }
      const locked = Boolean(document.body?.classList?.contains("modal-open") || document.documentElement?.classList?.contains("modal-open") || document.body?.dataset?.scrollLocked === "true");
      if (locked && !qsa(document, MODAL_SEL).some(vis)) ovOut.push({ element: "body", reason: "orphaned-scroll-lock" });
    }
    const seenR = new Set(), clickSel = "a, button, [role='menuitem'], [role='option'], [role='tab'], [role='treeitem'], [onclick], [hx-get], [hx-post]";
    for (const root of qsaDoc(`${MENU_ROOT_SEL}, header details[open], nav details[open]`)) {
      if (!vis(root)) continue;
      for (const row of root.querySelectorAll("li, [role='presentation'], .menu-item, .dropdown-item")) {
        if (!vis(row) || seenR.has(row) || row.matches(clickSel) || row.dataset.deadZoneAllowed || row.querySelector("input, select, textarea") || (row.tabIndex >= 0 && gcs(row).cursor === "pointer")) continue;
        const rr = rectOf(row);
        if (rr.width < 110 || rr.height < 28 || rr.height > 72) continue;
        const ctrls = qsa(row, "a[href], button, [role='menuitem']").filter(vis);
        if (ctrls.length !== 1) continue;
        const rt = txtOf(row), ct = txtOf(ctrls[0]);
        if (!rt || rt.length > ct.length + 2) continue;
        const cr = rectOf(ctrls[0]);
        if (cr.width < rr.width * 0.65 || cr.height < rr.height * 0.58) {
          seenR.add(row);
          dzOut.push({ row: desc(row), target: desc(ctrls[0]), rowWidthPx: rnd(rr.width), targetWidthPx: rnd(cr.width) });
        }
      }
    }
  }

  static _visibleRect(el, vw, vh) {
    const r = rectOf(el), maxR = min(vw, document.documentElement.clientWidth || vw), maxB = min(vh, document.documentElement.clientHeight || vh);
    let l = max(0, r.left), t = max(0, r.top), rt = min(maxR, r.right), bt = min(maxB, r.bottom);
    for (let cur = el; cur && cur !== document.body && cur !== document.documentElement; cur = cur.parentElement) {
      if (gcs(cur).position === "fixed") break;
      const p = cur.parentElement;
      if (!p || p === document.body || p === document.documentElement) break;
      const ps = gcs(p), ox = ps.overflowX || ps.overflow || "visible", oy = ps.overflowY || ps.overflow || "visible";
      const pr = (ox !== "visible" || oy !== "visible") ? rectOf(p) : null;
      if (pr && ox !== "visible") { l = max(l, pr.left); rt = min(rt, pr.right); }
      if (pr && oy !== "visible") { t = max(t, pr.top); bt = min(bt, pr.bottom); }
      if (rt <= l || bt <= t) return null;
    }
    return rt > l && bt > t ? { left: l, top: t, right: rt, bottom: bt, width: rt - l, height: bt - t } : null;
  }

  static _auditOverlayOcclusion(vw, vh, out) {
    const overlays = [], modalSel = "dialog[open], [aria-modal='true'], .drawer, [data-drawer], .bottom-sheet";
    const isBar = (box, cr, pos) => cr.width >= vw * 0.85 || (cr.height <= 180 && cr.width >= min(vw * 0.72, max(280, ((box.parentElement && rectOf(box.parentElement).width) || vw) * 0.85)) && (pos === "sticky" || box.matches("header, nav, [role='banner'], [role='navigation'], [role='tablist'], .topbar, .navbar")));
    for (const el of qsaDoc("*")) {
      if (!vis(el) || el.dataset.overlayOcclusionAllowed) continue;
      const s = gcs(el);
      if ((s.position !== "fixed" && s.position !== "sticky") || el.matches(MENU_SEL) || el.closest(MENU_SEL)) continue;
      const r = rectOf(el);
      if ((s.pointerEvents !== "none" && r.width >= vw * 0.85 && r.height >= vh * 0.85) || el.matches(modalSel)) continue;
      if (s.pointerEvents !== "none") {
        if (r.width >= 24 && r.height >= 20) overlays.push({ root: el, box: el, rect: r, isBar: isBar(el, r, s.position) });
      } else {
        for (const ch of el.querySelectorAll("*")) {
          if (!vis(ch)) continue;
          const cs = gcs(ch), ps = ch.parentElement ? gcs(ch.parentElement) : null, cr = rectOf(ch);
          if ((cs.pointerEvents !== "none" && cr.width >= vw * 0.85 && cr.height >= vh * 0.85) || ch.matches(modalSel) || ch.dataset.overlayOcclusionAllowed || ch.matches(MENU_SEL) || ch.closest(MENU_SEL)) continue;
          if (cs.pointerEvents !== "none" && (!ps || ps.pointerEvents === "none") && cr.width >= 24 && cr.height >= 20) overlays.push({ root: el, box: ch, rect: cr, isBar: isBar(ch, cr, cs.position) });
        }
      }
    }
    if (!overlays.length) return;
    const ctrlSel = `${ACT_SEL}, select, textarea, [role='switch']`;
    const seen = new Set(), docScroll = (document.documentElement.scrollHeight || 0) > vh + 4;
    for (const tgt of qsaDoc(`${ctrlSel}, img, [class*='avatar'], [data-avatar]`)) {
      if (!vis(tgt) || seen.has(tgt) || tgt.dataset.overlayOcclusionAllowed || tgt.closest("[aria-hidden='true'], [inert]")) continue;
      const tag = tgt.tagName.toLowerCase(), tr = rectOf(tgt), isCtrl = tgt.matches(ctrlSel);
      if ((tag === "img" && (tr.width < 24 || tr.height < 24 || tr.width > 220 || tr.height > 220)) || (tag === "a" && tr.width > 360 && tr.height > 180)) continue;
      if (!isCtrl && tag !== "img" && (tr.width < 24 || tr.height < 24 || tr.width > 160 || tr.height > 160 || tgt.querySelector("img, button, a[href], input, select, textarea"))) continue;
      const vr = DomGeometryAuditor._visibleRect(tgt, vw, vh);
      if (!vr) continue;
      let scrollAnc = false, scrolledAnc = false;
      for (let p = tgt.parentElement; p && p !== document.body && p !== document.documentElement; p = p.parentElement) {
        const oy = gcs(p).overflowY;
        if ((oy === "auto" || oy === "scroll") && p.scrollHeight > p.clientHeight + 4) { scrollAnc = true; if (p.scrollTop > 4) scrolledAnc = true; }
      }
      const scrolled = (window.scrollY || 0) > 4 || scrolledAnc, feed = docScroll || scrollAnc;
      for (const ov of overlays) {
        if (ov.root.contains(tgt) || tgt.contains(ov.root)) continue;
        if (ov.isBar && !((!scrolled && ov.rect.top <= 96 && ov.rect.bottom <= 220) || (!feed && ov.rect.bottom >= vh - 24 && ov.rect.top >= vh - 160))) continue;
        const ix0 = max(ov.rect.left, vr.left), iy0 = max(ov.rect.top, vr.top), ix1 = min(ov.rect.right, vr.right), iy1 = min(ov.rect.bottom, vr.bottom);
        const iw = ix1 - ix0, ih = iy1 - iy0;
        if (iw < 6 || ih < 6 || iw * ih < min(180, vr.width * vr.height * 0.15)) continue;
        const hit = typeof document.elementFromPoint === "function" ? document.elementFromPoint((ix0 + ix1) / 2, (iy0 + iy1) / 2) : ov.box;
        if (hit && (ov.box === hit || ov.box.contains(hit) || ov.root.contains(hit)) && !tgt.contains(hit)) {
          seen.add(tgt);
          out.push({ overlay: desc(ov.box), occluded: desc(tgt), overlapPx: `${rnd(iw)}x${rnd(ih)}` });
          break;
        }
      }
    }
  }

  static _auditSiblingContentCollisions(out) {
    const seen = new Set(), itemSel = "button, [role='option'], [role='listitem'], article, .card, [class*='card'], [class*='item'], [class*='episode'], li";
    for (const elA of qsaDoc(itemSel)) {
      if (!vis(elA) || elA.dataset.overlayOcclusionAllowed) continue;
      const sA = gcs(elA);
      if (sA.position === "fixed" || sA.position === "absolute" || sA.position === "sticky" || sA.display === "inline" || sA.display === "contents") continue;
      const rA = rectOf(elA);
      if (rA.width <= 48 && rA.height <= 48) continue;
      const boxA = DomGeometryAuditor._paintedInFlowBox(elA, sA, rA);
      for (let sib = elA.nextElementSibling, n = 0; sib && n < 4; sib = sib.nextElementSibling) {
        if (!vis(sib) || sib.dataset.overlayOcclusionAllowed) continue;
        const sB = gcs(sib);
        if (sB.position === "fixed" || sB.position === "absolute" || sB.position === "sticky" || sB.display === "contents") continue;
        n += 1;
        const rB = rectOf(sib);
        if (rB.width <= 48 && rB.height <= 48) continue;
        const iw = min(boxA.right, rB.right) - max(boxA.left, rB.left), ih = min(boxA.bottom, rB.bottom) - max(boxA.top, rB.top);
        const key = `${desc(elA)}@${rnd(rA.top)}>${desc(sib)}@${rnd(rB.top)}`;
        if (iw > 4 && ih > 3 && !seen.has(key)) {
          seen.add(key);
          out.push({ overlay: desc(elA), occluded: desc(sib), overlapPx: `${rnd(iw)}x${rnd(ih)}`, reason: "sibling-overflow-collision" });
        }
      }
    }
  }

  static _paintedInFlowBox(el, s, r) {
    let left = r.left, top = r.top, right = r.right, bottom = r.bottom;
    const oxVis = (s.overflowX || s.overflow || "visible") === "visible", oyVis = (s.overflowY || s.overflow || "visible") === "visible";
    if (!oxVis && !oyVis) return { left, top, right, bottom };
    const cleanTree = !qsa(el, "*").some((d) => {
      const ds = gcs(d), atomic = !isEl(d) || ATOMIC_BOX.has(d.tagName.toLowerCase());
      return ["absolute", "fixed"].includes(ds.position) || ds.visibility === "hidden" || Number(ds.opacity) === 0 || (!atomic && ((ds.overflowX || ds.overflow || "visible") !== "visible" || (ds.overflowY || ds.overflow || "visible") !== "visible"));
    });
    if (cleanTree && typeof document.createRange === "function") {
      try {
        const rng = document.createRange(); rng.selectNodeContents(el);
        const rr = rectOf(rng);
        if (rr && rr.width > 0 && rr.height > 0) {
          if (oxVis) { left = min(left, rr.left); right = max(right, rr.right); }
          if (oyVis) { top = min(top, rr.top); bottom = max(bottom, rr.bottom); }
        }
      } catch (_e) {}
    }
    const stack = Array.from(el.children).map((c) => ({ n: c, ox: oxVis, oy: oyVis }));
    while (stack.length) {
      const { n: ch, ox, oy } = stack.pop();
      if (!vis(ch)) continue;
      const cs = gcs(ch);
      if (cs.position === "fixed" || cs.position === "absolute" || ch.matches(MENU_SEL)) continue;
      const cr = rectOf(ch);
      if (ox) { left = min(left, cr.left); right = max(right, cr.right); }
      if (oy) { top = min(top, cr.top); bottom = max(bottom, cr.bottom); }
      const cOx = ox && (cs.overflowX || cs.overflow || "visible") === "visible", cOy = oy && (cs.overflowY || cs.overflow || "visible") === "visible";
      if (cOx || cOy) for (const k of ch.children) stack.push({ n: k, ox: cOx, oy: cOy });
    }
    return { left, top, right, bottom };
  }

  static _auditDesktopProportions(vw, isMobile, out) {
    if (isMobile || vw < 1024) return;
    const anchors = qsa(document, "main > *, section, [class*='hero'], [class*='profile'], [class*='summary']").filter((el) => {
      if (!vis(el) || el.closest(`header, nav, footer, ${MODAL_SEL}`)) return false;
      const r = rectOf(el);
      return r.height >= 44 && r.height <= 640 && r.width >= 880 && r.width < vw * 0.96;
    });
    for (const p of qsaDoc("section, article, .panel, [class*='composer'], [class*='workspace'], [class*='editor']")) {
      if (!vis(p) || p.closest(`form, ${MODAL_SEL}, .popover, header, nav, aside, footer`)) continue;
      const pr = rectOf(p);
      if (pr.width <= 200 || pr.width > 520 || pr.height < 220) continue;
      const grid2 = qsa(p, "div, section, fieldset").slice(0, 80).some((n) => isEl(n) && gcs(n).display === "grid" && (gcs(n).gridTemplateColumns || "").trim().split(/\s+/).length >= 2);
      const mEl = p.closest("main"), mr = mEl ? rectOf(mEl) : null;
      const mid = abs(pr.left - (vw - pr.right)) <= 72 || Boolean(mr && abs((pr.left - mr.left) - (mr.right - pr.right)) <= 72);
      if (!grid2 && Boolean(p.querySelector("form")) && pr.width >= 440 && mid) continue;
      const sibW = anchors.reduce((mx, a) => (a === p || a.contains(p) || p.contains(a) ? mx : max(mx, rectOf(a).width)), 0);
      if (sibW < 880 || pr.width / sibW >= 0.62) continue;
      const ctrls = qsa(p, "input:not([type='hidden']), textarea, select, button, [role='switch'], [role='combobox']").filter(vis);
      if (grid2 || ctrls.some((c) => c.tagName.toLowerCase() === "textarea") || ctrls.length >= 5) {
        out.push({ element: desc(p), panelWidthPx: rnd(pr.width), surroundingWidthPx: rnd(sibW), viewportWidth: vw, controls: ctrls.length });
      }
    }
  }

  static _auditDesktopMobilePrompts(vw, isMobile, out) {
    if (isMobile || vw < 1024 || (window.matchMedia && window.matchMedia("(pointer: coarse)").matches)) return;
    const phraseRe = /\b(?:add\s+to\s+(?:your\s+)?home\s+screen|for\s+full[- ]?screen\s+one[- ]?tap\s+access)\b|\u043d\u0430\s+\u044d\u043a\u0440\u0430\u043d\s+\u0434\u043e\u043c\u043e\u0439/i;
    for (const el of qsaDoc("button, a, [role='button'], [data-pwa-install], [data-pwa-install-wrap], div, section, aside")) {
      if (!vis(el)) continue;
      const r = rectOf(el), txt = txtOf(el);
      if (r.width > 960 || r.height > 220 || !txt || txt.length > 220) continue;
      if (phraseRe.test(txt) || /^install\s+(?:the\s+)?app$/i.test(txt) || (el.matches("[data-pwa-install], [data-pwa-install-wrap]") && /install|home\s*screen/i.test(txt))) {
        if (el.parentElement && el.parentElement.closest("[data-pwa-install-wrap]")) continue;
        out.push({ element: desc(el), text: txt.slice(0, 120) });
      }
    }
  }

  static _auditFormActionBalance(out) {
    const seen = new Set();
    for (const form of qsaDoc("form")) {
      if (!vis(form) || form.closest(`${MODAL_SEL}, header, nav, aside, footer, table`)) continue;
      const inputs = qsa(form, TEXT_IN_SEL).filter(vis);
      if (!inputs.length) continue;
      const maxInW = max(...inputs.map((i) => rectOf(i).width));
      if (maxInW < 320) continue;
      const cands = qsa(form, "div, footer");
      if (isEl(form.nextElementSibling)) cands.push(form.nextElementSibling);
      const fr = rectOf(form);
      for (const row of cands) {
        if (!vis(row) || seen.has(row) || (row.closest("form") && row.closest("form") !== form)) continue;
        const rr = rectOf(row);
        if (rr.width < 320 || rr.width > 580 || rr.height > 96) continue;
        const btns = qsa(row, "button, a[href], [role='button']").filter((b) => vis(b) && b.parentElement === row);
        if (btns.length < 1 || btns.length > 2) continue;
        if (Array.from(row.children).some((ch) => vis(ch) && !btns.includes(ch)) || txtOf(row).length > btns.map(txtOf).join(" ").length + 4) continue;
        const minL = min(...btns.map((b) => rectOf(b).left)), maxR = max(...btns.map((b) => rectOf(b).right));
        const minW = btns.length >= 2 ? 64 : 80, flushR = abs(rr.right - maxR) <= 24 || abs(fr.right - maxR) <= 48;
        if (flushR && btns.every((b) => { const bw = rectOf(b).width; return bw >= minW && bw <= 240; })) continue;
        if (minL - rr.left > rr.width * 0.44 && btns.reduce((s, b) => s + rectOf(b).width, 0) < maxInW * 0.68) {
          seen.add(row);
          out.push({ row: desc(row), leftGapPx: rnd(minL - rr.left), rowWidthPx: rnd(rr.width) });
        }
      }
    }
  }

  static _auditFormControlPsychology(vw, isMobile, cOut, bOut, lOut) {
    const A = DomGeometryAuditor;
    if (isMobile || vw < 768) return;
    const sNumRe = /(?:^|[\s._-])(?:height|weight|age|zip|postal|cvv|cvc|otp|pin|price|rate|amount|fee|qty|quantity|port)(?:$|[\s._-])/i;
    const dyRe = /(?:^|[\s._-])(?:birth_?day|dob_?day|day|birth_?year|dob_?year|year)(?:$|[\s._-])/i, moRe = /(?:^|[\s._-])(?:birth_?month|dob_?month|month)(?:$|[\s._-])/i;
    if (vw >= 1024) {
      const ctrlSel = `${TEXT_IN_SEL}:not([type='range']):not([type='file']):not([type='submit']):not([type='button']):not([type='reset']), select, [role='combobox'], [aria-haspopup='listbox']`;
      for (const el of qsaDoc(ctrlSel)) {
        if (!vis(el) || el.dataset.wideInputAllowed || A._isSearchControl(el)) continue;
        const r = rectOf(el);
        if (r.width > 660) { cOut.push({ element: desc(el), widthPx: rnd(r.width), maxPx: 660 }); continue; }
        const mEl = el.closest(MODAL_SEL);
        if (mEl && rectOf(mEl).width <= 480 && qsa(mEl, ctrlSel).filter(vis).length <= 2) continue;
        const meta = A._controlFieldMeta(el), it = attr(el, "type").toLowerCase(), im = attr(el, "inputmode").toLowerCase(), ml = Number(attr(el, "maxlength") || 0);
        const isNum = it === "number" || im === "numeric" || im === "decimal" || (ml > 0 && ml <= 8) || sNumRe.test(meta);
        if (dyRe.test(meta) && r.width > 240) cOut.push({ element: desc(el), widthPx: rnd(r.width), maxPx: 240 });
        else if (moRe.test(meta) && r.width > 300) cOut.push({ element: desc(el), widthPx: rnd(r.width), maxPx: 300 });
        else if (isNum && r.width > 330) cOut.push({ element: desc(el), widthPx: rnd(r.width), maxPx: 330 });
      }
      for (const b of qsaDoc("button, input[type='submit'], input[type='button'], a[class*='btn'], a[class*='button'], [role='button']")) {
        if (!vis(b) || b.dataset.wideButtonAllowed || b.closest(`${MODAL_SEL}, .popover, header, nav, aside, table`)) continue;
        if (b.hasAttribute("aria-expanded") || b.hasAttribute("aria-haspopup") || b.querySelector("input[type='file']") || b.matches("[role='tab'], [role='menuitem'], [role='option'], [role='switch'], [role='combobox']")) continue;
        const br = rectOf(b);
        if (br.width <= 420 || br.height < 34 || br.height > 68) continue;
        const txt = (b.innerText || b.value || b.textContent || "").replace(/\s+/g, " ").trim(), bt = b.tagName.toLowerCase();
        if (bt !== "button" && bt !== "input" && /\b(?:drop|upload|search|cmd\s*\+\s*k|\u2318k)\b/i.test(`${b.className} ${txt}`)) continue;
        if (txt.length > 0 && txt.length <= 48) bOut.push({ element: desc(b), widthPx: rnd(br.width), text: txt });
      }
    }
    A._auditDivorcedLabelHints(lOut);
  }

  static _auditDivorcedLabelHints(lOut) {
    const seen = new Set(), cntRe = /^\d+\s*(?:\/|of)\s*\d+$/i;
    const togSel = "input[type='checkbox'], input[type='radio'], [role='switch'], [role='checkbox'], [role='radio']";
    for (const lbl of qsaDoc("label, .form-label, [class*='form-label'], [class*='field-label'], [class*='input-label']")) {
      if (!vis(lbl) || lbl.closest("[role='radiogroup']") || lbl.querySelector("input, select, textarea, button, [role='switch'], [role='combobox']")) continue;
      const fid = lbl.getAttribute("for"), fel = fid ? document.getElementById(fid) : null;
      if (fel && fel.matches(togSel)) continue;
      const par = lbl.parentElement;
      if (par && rectOf(par).height <= 56 && par.querySelector(togSel)) continue;
      const lr = rectOf(lbl), hint = qsa(lbl, "small, span, em").filter((c) => vis(c) && c.parentElement === lbl && !c.querySelector("a, button")).pop();
      if (hint && lr.width >= 260 && lr.height <= 44 && !seen.has(lbl)) {
        const ht = (hint.textContent || "").trim();
        if (ht && !cntRe.test(ht) && !/count|limit/i.test(hint.className || "")) {
          const hr = rectOf(hint);
          if (hr.right >= lr.right - 24) {
            const ft = txtOf(lbl), tr = DomGeometryAuditor._measurePrefixRight(lbl, hint, lr, ft, ht);
            if (hr.left - tr > 180) { seen.add(lbl); lOut.push({ element: desc(lbl), gapPx: rnd(hr.left - tr), text: ft.slice(0, 80) }); }
          }
        }
        continue;
      }
      if (!par || seen.has(par) || par.children.length !== 2 || par.children[0] !== lbl) continue;
      const sib = par.children[1];
      if (!vis(sib) || !sib.matches("small, span, em") || sib.querySelector("a, button")) continue;
      const pr = rectOf(par), hr = rectOf(sib), st = (sib.textContent || "").trim();
      if (pr.width < 260 || pr.height > 44 || abs(hr.top - lr.top) > 14 || hr.right < pr.right - 24 || !st || cntRe.test(st) || /count|limit/i.test(sib.className || "")) continue;
      if (hr.left - lr.right > 180) { seen.add(par); lOut.push({ element: desc(par), gapPx: rnd(hr.left - lr.right), text: txtOf(par).slice(0, 80) }); }
    }
  }

  static _measurePrefixRight(lbl, hintEl, lr, fullTxt, hintTxt) {
    try {
      const range = document.createRange(); range.setStart(lbl, 0); range.setEndBefore(hintEl);
      const tr = rectOf(range); if (tr.width > 0) return tr.right;
    } catch (_e) {}
    return lr.left + max(1, fullTxt.length - hintTxt.length) * (parseFloat(gcs(lbl).fontSize || "14") * 0.62);
  }

  static _isSearchControl(el) {
    if (el.closest("header, nav, [role='banner'], [role='search']")) return true;
    for (let d = 0, cur = el.parentElement; cur && d < 3; d++, cur = cur.parentElement) {
      if (/\bsearch(?:[-_ ]?(?:bar|box|input|field|wrap))?\b/i.test(typeof cur.className === "string" ? cur.className : "") && rectOf(cur).height <= 80) return true;
    }
    if (attr(el, "type").toLowerCase() === "search" || attr(el, "role") === "searchbox") return true;
    if (["q", "query", "search", "filter", "keywords"].includes(attr(el, "name").toLowerCase())) return true;
    return SEARCH_HINT_RE.test(`${el.id} ${typeof el.className === "string" ? el.className : ""} ${attr(el, "placeholder")} ${attr(el, "aria-label")}`.trim());
  }

  static _controlFieldMeta(el) {
    const sh = el.parentElement ? el.parentElement.querySelector("input[type='hidden']") : null;
    const sm = sh ? `${attr(sh, "name")} ${sh.id || ""}` : "", al = attr(el, "aria-label");
    const lbid = attr(el, "aria-labelledby").trim().split(/\s+/)[0], lbel = lbid ? document.getElementById(lbid) : null;
    let lt = lbel ? (lbel.textContent || "").trim() : "";
    if (!lt && el.id) {
      const fl = qsa(document, "label[for]").find((l) => l.getAttribute("for") === el.id);
      if (fl) lt = (fl.textContent || "").trim();
    }
    if (!lt && el.parentElement && el.previousElementSibling && el.previousElementSibling.matches("label, .form-label, [class*='label']")) lt = (el.previousElementSibling.textContent || "").trim();
    const cl = SHORT_LBL_RE.test(lt) ? lt.replace(/\([^)]*\)|\*/g, " ") : "", ca = SHORT_LBL_RE.test(al.trim()) ? al : "";
    return `${attr(el, "name")} ${el.id || ""} ${sm} ${ca} ${cl}`.replace(/([a-z0-9])([A-Z])/g, "$1_$2");
  }

  static _auditFonts(failedOut) {
    let loaded = 0;
    if (document.fonts && typeof document.fonts.forEach === "function") document.fonts.forEach((f) => { if (f.status === "loaded") loaded += 1; else if (f.status === "error") failedOut.push({ family: f.family, status: f.status }); });
    const h1 = document.querySelector("h1"), hs = h1 ? gcs(h1) : null, bs = document.body ? gcs(document.body) : { fontFamily: "", fontSize: "" };
    return { bodyFont: bs.fontFamily, bodySize: bs.fontSize, h1Font: hs ? hs.fontFamily : null, h1Size: hs ? hs.fontSize : null, loadedFaces: loaded };
  }

  static _auditHeaderSymmetry(out, orphOut, maxDrift) {
    const signOutRe = /^(?:sign\s*out|log\s*out|\u0432\u044b\u0439\u0442\u0438|\u05d4\u05ea\u05e0\u05ea\u05e7)$/i;
    for (const hdr of qsaDoc("header, [role='banner'], .topbar, .app-header, .navbar")) {
      if (!vis(hdr)) continue;
      const so = qsa(hdr, "button, a").find((c) => vis(c) && signOutRe.test((c.textContent || "").trim()));
      if (so && !hdr.querySelector("[data-user-identity], .avatar, .user-chip, .user-name, .user-menu, .account-menu") && !/@\S+\.\S+/.test(hdr.innerText || "")) {
        const sr = rectOf(so);
        const near = qsa(hdr, "span, div, button, strong").some((n) => {
          if (!vis(n) || n === so || n.contains(so) || n.children.length > 0) return false;
          const t = (n.textContent || "").trim();
          return abs(rectOf(n).right - sr.left) < 220 && t.length >= 2 && t.length <= 40 && !/paused|sync|utc|online/i.test(t);
        });
        if (!near) orphOut.push({ header: desc(hdr), signOutControl: desc(so) });
      }
      const kids = Array.from(hdr.children).filter(vis);
      if (kids.length !== 3) continue;
      const hr = rectOf(hdr), mr = rectOf(kids[1]), drift = rnd(((mr.left + mr.width / 2) - (hr.left + hr.width / 2)) * 10) / 10;
      if (abs(drift) > maxDrift && mr.left > hr.left + hr.width * 0.2 && mr.right < hr.right - hr.width * 0.2) out.push({ header: desc(hdr), middleChild: desc(kids[1]), driftPx: drift });
    }
  }

  static _auditTabsAndSegments(isMobile, unhiOut, wrapOut) {
    const A = DomGeometryAuditor;
    for (const grp of qsaDoc(TAB_GRP_SEL)) {
      if (!vis(grp)) continue;
      let items = qsa(grp, "button, a, [role='tab']").filter((el) => vis(el) && el.parentElement === grp);
      if (items.length < 2) items = qsa(grp, "[role='tab']").filter((el) => vis(el) && el.closest(TAB_GRP_SEL) === grp);
      if (items.length < 2) continue;
      const isVert = attr(grp, "aria-orientation") === "vertical" || (!isMobile && String(gcs(grp).flexDirection || "").startsWith("column"));
      const tops = items.map((el) => rectOf(el).top);
      if (!isVert && max(...tops) - min(...tops) > 8) wrapOut.push({ group: desc(grp), itemCount: items.length });
      const rgbs = items.map((el) => A._parseRgb(gcs(el).backgroundColor)), trgbs = items.map((el) => A._parseRgb(gcs(el).color));
      const wts = items.map((el) => gcs(el).fontWeight || "400"), shd = items.map((el) => gcs(el).boxShadow || "none"), brd = items.map((el) => (gcs(el).borderBottomColor || "") + (gcs(el).borderColor || ""));
      let bgD = 0, txD = 0;
      for (let i = 1; i < rgbs.length; i++) { bgD = max(bgD, A._rgbDelta(rgbs[0], rgbs[i])); txD = max(txD, A._rgbDelta(trgbs[0], trgbs[i])); }
      if (bgD < 22 && !(txD >= 35 && new Set(wts).size > 1) && new Set(shd).size <= 1 && new Set(brd).size <= 1) unhiOut.push({ group: desc(grp), itemCount: items.length, maxBgDelta: rnd(bgD) });
    }
  }

  static _auditKpiComprehension(out) {
    const units = new Set(["kb", "mb", "gb", "tb", "pb", "ms", "sec", "min", "hr", "hrs", "am", "pm", "utc"]);
    for (const card of qsaDoc(KPI_SEL)) {
      if (!vis(card) || card.dataset.compactKpiAllowed || (card.parentElement && card.parentElement.closest(KPI_SEL))) continue;
      const raw = txtOf(card);
      if (!raw || !/\d/.test(raw)) continue;
      const words = (raw.match(/[A-Za-z\u0400-\u04FF\u0590-\u05FF]{2,}/g) || []).filter((w) => !units.has(w.toLowerCase()));
      if (words.length < 3) out.push({ card: desc(card), text: raw.slice(0, 80), explanatoryWords: words.length });
    }
  }

  static _parseRgb(str) {
    if (!str || str === "transparent") return [0, 0, 0, 0];
    const m = str.match(/rgba?\(\s*(\d+)[,\s]+(\d+)[,\s]+(\d+)(?:[,/\s]+([\d.]+))?/);
    if (m) { const a = m[4] !== undefined ? Number(m[4]) : 1; return [Number(m[1]) * a, Number(m[2]) * a, Number(m[3]) * a, a * 255]; }
    try {
      if (!DomGeometryAuditor._ctx) { const c = document.createElement("canvas"); c.width = 1; c.height = 1; DomGeometryAuditor._ctx = c.getContext("2d", { willReadFrequently: true }); }
      const ctx = DomGeometryAuditor._ctx;
      if (ctx) { ctx.clearRect(0, 0, 1, 1); ctx.fillStyle = str; ctx.fillRect(0, 0, 1, 1); const d = ctx.getImageData(0, 0, 1, 1).data, a = d[3] / 255; return [d[0] * a, d[1] * a, d[2] * a, d[3]]; }
    } catch (_e) {}
    return [0, 0, 0, 0];
  }

  static _rgbDelta(a, b) { return abs(a[0] - b[0]) + abs(a[1] - b[1]) + abs(a[2] - b[2]) + abs(a[3] - b[3]) * 0.5; }

  static _hasHorizontalScrollAncestor(el, vw) {
    const legitSel = `table, pre, code, [role='region'], ${TAB_GRP_SEL}, .carousel, [class*='table'], [class*='carousel'], [class*='pill'], [class*='track'], [class*='tabs'], [data-horizontal-scroll]`;
    const wrapSel = "main, body, .app, .shell, .page, section, #app, #root, [class*='app-shell'], [class*='page-shell']";
    for (let cur = el.parentElement; cur && cur !== document.body && cur !== document.documentElement; cur = cur.parentElement) {
      const ox = gcs(cur).overflowX || gcs(cur).overflow || "";
      if ((ox !== "auto" && ox !== "scroll") || cur.scrollWidth <= cur.clientWidth + 1) continue;
      const legit = cur.matches(legitSel) || Array.from(cur.children).some((c) => isEl(c) && c.matches("table, pre, code"));
      if (!legit && cur.matches(wrapSel) && rectOf(cur).width > vw * 0.9) continue;
      return true;
    }
    return false;
  }

  static _isStyleHidden(el) {
    for (let cur = el; isEl(cur); cur = cur.parentElement) {
      const s = gcs(cur);
      if (s.display === "none" || s.visibility === "hidden" || Number(s.opacity) === 0) return true;
    }
    return false;
  }

  static _isVisible(el) { const r = rectOf(el); return r.width > 0 && r.height > 0 && !DomGeometryAuditor._isStyleHidden(el); }
  static _describe(el) {
    const id = el.id ? `#${el.id}` : "", cls = typeof el.className === "string" && el.className.trim() ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".") : "";
    return `${el.tagName.toLowerCase()}${id}${cls}`;
  }
}

return DomGeometryAuditor.run();
})();
