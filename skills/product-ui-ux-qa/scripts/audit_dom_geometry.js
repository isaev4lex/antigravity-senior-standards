/**
 * @fileoverview Universal DOM Geometry, Multi-Device Responsiveness, Viewport Proportion & Interactive UX Auditor.
 * Evaluate at BOTH Desktop (1440px) AND Mobile (390px) widths alongside live user-journey click-throughs & 2x PNGs.
 * @license Apache-2.0
 */
(() => {
  const MODAL_SELECTOR = "dialog, [role='dialog'], [role='alertdialog'], [aria-modal='true'], .modal, .drawer, [data-modal], [data-drawer], .bottom-sheet";
  const TRANSIENT_MENU_SELECTOR = "[role='menu'], .dropdown-menu, .submenu, .sub-menu, .account-dropdown, .user-dropdown, [data-dropdown-menu], [data-submenu], header details[open] > :not(summary), nav details[open] > :not(summary)";
  const EXACT_SHORT_LABEL_RE = /^(?:birth\s+|dob\s+|expiry\s+|start\s+|end\s+|unit\s+|hourly\s+|total\s+)?(?:height|weight|age|zip(?:\s*code)?|postal(?:\s*code)?|cvv|cvc|otp|pin|price|rate|amount|fee|qty|quantity|port|day|month|year)(?:\s*\([^)]{1,12}\))?\s*\*?$/i;
  const SEARCH_INPUT_HINT_RE = /^(?:search|filter)\b|\bsearch[-_ ]?(?:bar|box|input|field|query)\b|\u043f\u043e\u0438\u0441\u043a|\u05d7\u05d9\u05e4\u05d5\u05e9/i;

  class DomGeometryAuditor {
    static run(options = {}) {
      const vw = window.innerWidth, vh = window.innerHeight, isMobile = vw <= 640;
      const minTargetPx = Number(options.minTargetPx) || (isMobile ? 40 : 32);
      const maxInsetDeltaPx = Number(options.maxInsetDeltaPx) || 2.0;
      const maxHeaderCenterDriftPx = Number(options.maxHeaderCenterDriftPx) || 6.0;
      const b = {
        clipped: [], tinyTargets: [], asymmetricInsets: [], offViewport: [], offCenterHeaders: [],
        unhighlightedTabGroups: [], wrappedSegmentedControls: [], iosZoomInputs: [], unadaptedWideTables: [],
        rawListTextareas: [], enumLeaks: [], orphanedSignOutHeaders: [], unexplainedKpiCards: [],
        squeezedWorkspaces: [], desktopMobilePromptLeaks: [], orphanedButtonRows: [],
        oversizedFormControls: [], oversizedActionButtons: [], divorcedLabelHints: [],
        openTransientOverlays: [], deadZoneMenuRows: [], brokenMedia: [], fixedOverlayOcclusions: [], failedFonts: [], surfaceRadii: {},
      };
      const nativeSelects = Array.from(document.querySelectorAll("select"))
        .filter((el) => el instanceof HTMLElement && DomGeometryAuditor._isVisible(el) && !el.dataset.nativeSelectAllowed)
        .map((el) => DomGeometryAuditor._describe(el));
      const vvW = window.visualViewport && window.visualViewport.width > 0 ? window.visualViewport.width : vw;
      const scrW = isMobile && window.screen && window.screen.width >= 320 && window.screen.width <= 640 ? window.screen.width : vw;
      const effectiveVw = isMobile ? Math.round(Math.min(vw, vvW, scrW)) : vw;
      const pageHorizontalOverflowPx = Math.max(0, Math.round(Math.max(document.documentElement.scrollWidth, vw) - effectiveVw));

      DomGeometryAuditor._scanVisibleElements(effectiveVw, isMobile, minTargetPx, maxInsetDeltaPx, b);
      DomGeometryAuditor._auditHeaderSymmetry(b.offCenterHeaders, b.orphanedSignOutHeaders, maxHeaderCenterDriftPx);
      DomGeometryAuditor._auditTabsAndSegments(b.unhighlightedTabGroups, b.wrappedSegmentedControls);
      DomGeometryAuditor._auditKpiComprehension(b.unexplainedKpiCards);
      DomGeometryAuditor._auditDesktopProportions(vw, isMobile, b.squeezedWorkspaces);
      DomGeometryAuditor._auditDesktopMobilePrompts(vw, isMobile, b.desktopMobilePromptLeaks);
      DomGeometryAuditor._auditFormActionBalance(b.orphanedButtonRows);
      DomGeometryAuditor._auditFormControlPsychology(vw, isMobile, b.oversizedFormControls, b.oversizedActionButtons, b.divorcedLabelHints);
      DomGeometryAuditor._auditInteractionErgonomics(vw, vh, options, b.openTransientOverlays, b.deadZoneMenuRows);
      DomGeometryAuditor._auditOverlayOcclusion(vw, vh, b.fixedOverlayOcclusions);
      const fontSummary = DomGeometryAuditor._auditFonts(b.failedFonts);

      return {
        viewport: { width: vw, height: vh, dpr: window.devicePixelRatio, isMobile }, fontSummary, pageHorizontalOverflowPx,
        nativeSelectCount: nativeSelects.length, clippedCount: b.clipped.length, offViewportCount: b.offViewport.length,
        tinyTargetCount: b.tinyTargets.length, asymmetricInsetCount: b.asymmetricInsets.length,
        offCenterHeaderCount: b.offCenterHeaders.length, orphanedSignOutCount: b.orphanedSignOutHeaders.length,
        unhighlightedTabGroupCount: b.unhighlightedTabGroups.length, wrappedSegmentedControlCount: b.wrappedSegmentedControls.length,
        iosZoomInputCount: b.iosZoomInputs.length, unadaptedWideTableCount: b.unadaptedWideTables.length,
        rawListTextareaCount: b.rawListTextareas.length, enumLeakCount: b.enumLeaks.length,
        unexplainedKpiCardCount: b.unexplainedKpiCards.length, squeezedWorkspaceCount: b.squeezedWorkspaces.length,
        desktopMobilePromptLeakCount: b.desktopMobilePromptLeaks.length, orphanedButtonRowCount: b.orphanedButtonRows.length,
        oversizedFormControlCount: b.oversizedFormControls.length, oversizedActionButtonCount: b.oversizedActionButtons.length,
        divorcedLabelHintCount: b.divorcedLabelHints.length, openTransientOverlayCount: b.openTransientOverlays.length,
        deadZoneMenuRowCount: b.deadZoneMenuRows.length, brokenMediaCount: b.brokenMedia.length,
        fixedOverlayOcclusionCount: b.fixedOverlayOcclusions.length, failedFontCount: b.failedFonts.length,
        surfaceRadii: b.surfaceRadii, nativeSelects, clipped: b.clipped.slice(0, 20), offViewport: b.offViewport.slice(0, 20),
        tinyTargets: b.tinyTargets.slice(0, 20), asymmetricInsets: b.asymmetricInsets.slice(0, 20),
        offCenterHeaders: b.offCenterHeaders, orphanedSignOutHeaders: b.orphanedSignOutHeaders,
        unhighlightedTabGroups: b.unhighlightedTabGroups, wrappedSegmentedControls: b.wrappedSegmentedControls,
        iosZoomInputs: b.iosZoomInputs, unadaptedWideTables: b.unadaptedWideTables, rawListTextareas: b.rawListTextareas,
        enumLeaks: b.enumLeaks, unexplainedKpiCards: b.unexplainedKpiCards, squeezedWorkspaces: b.squeezedWorkspaces,
        desktopMobilePromptLeaks: b.desktopMobilePromptLeaks, orphanedButtonRows: b.orphanedButtonRows,
        oversizedFormControls: b.oversizedFormControls.slice(0, 25), oversizedActionButtons: b.oversizedActionButtons.slice(0, 20),
        divorcedLabelHints: b.divorcedLabelHints.slice(0, 25), openTransientOverlays: b.openTransientOverlays.slice(0, 15),
        deadZoneMenuRows: b.deadZoneMenuRows.slice(0, 20), brokenMedia: b.brokenMedia.slice(0, 20),
        fixedOverlayOcclusions: b.fixedOverlayOcclusions.slice(0, 20), failedFonts: b.failedFonts,
      };
    }

    static _scanVisibleElements(vw, isMobile, minTargetPx, maxInsetDeltaPx, b) {
      const surfaceSelector = `${MODAL_SELECTOR}, [role='listbox'], [role='menu'], [role='tooltip'], [role='alert'], .popover, .toast, .notification, .card, .dropdown`;
      const enumLeakRe = /^[a-d]\s*[-:]\s+[A-Za-z]/;
      const rawListHintRe = /\b(?:one\s+per\s+line|per\s+line|targets?|hosts?|domains?|cidrs?|ips?|allowlist|whitelist)\b/i;

      for (const el of document.querySelectorAll("*")) {
        if (!(el instanceof HTMLElement)) continue;
        const tag = el.tagName.toLowerCase();
        if (tag === "img" && !el.dataset.brokenMediaAllowed && el.complete && el.naturalWidth === 0) {
          const rawSrc = el.getAttribute("src"), srcset = el.getAttribute("srcset");
          if (((rawSrc && rawSrc.trim()) || (srcset && srcset.trim()) || (rawSrc === null && el.currentSrc)) && el.getAttribute("width") !== "0" && el.getAttribute("height") !== "0" && !el.closest("[hidden], [aria-hidden='true'], [inert], template") && !DomGeometryAuditor._isStyleHidden(el) && (!el.parentElement || DomGeometryAuditor._isVisible(el.parentElement))) {
            b.brokenMedia.push({ element: DomGeometryAuditor._describe(el), src: (el.currentSrc || rawSrc || "").slice(0, 80) });
          }
        }
        if (!DomGeometryAuditor._isVisible(el)) continue;
        const style = getComputedStyle(el), rect = el.getBoundingClientRect();
        if (tag === "video" && !el.dataset.brokenMediaAllowed && (el.error || (!el.srcObject && ((el.networkState === 3 && Boolean((el.getAttribute("src") || "").trim() || el.querySelector("source[src]"))) || (el.readyState >= 1 && el.videoWidth === 0 && Boolean(el.currentSrc || (el.getAttribute("src") || "").trim())))))) {
          b.brokenMedia.push({ element: DomGeometryAuditor._describe(el), errorCode: el.error ? el.error.code : el.networkState });
        }

        if ((style.overflowX === "hidden" || style.overflowX === "clip") && style.textOverflow !== "ellipsis" && el.scrollWidth > el.clientWidth + 2 && !el.dataset.ellipsisAllowed) {
          b.clipped.push({ element: DomGeometryAuditor._describe(el), text: (el.innerText || "").trim().slice(0, 80), clientWidth: Math.round(el.clientWidth), scrollWidth: Math.round(el.scrollWidth) });
        }
        if ((rect.right > vw + 1 || rect.left < -1) && !DomGeometryAuditor._hasHorizontalScrollAncestor(el)) {
          b.offViewport.push({ element: DomGeometryAuditor._describe(el), left: Math.round(rect.left * 10) / 10, right: Math.round(rect.right * 10) / 10, viewportWidth: vw });
        }

        const isInlineLink = tag === "a" && style.display === "inline";
        const wrappingLabel = tag === "input" && (el.getAttribute("type") === "checkbox" || el.getAttribute("type") === "radio") ? el.closest("label") : null;
        const labelRect = wrappingLabel ? wrappingLabel.getBoundingClientRect() : null;
        const coveredByLabel = Boolean(labelRect && labelRect.width >= minTargetPx && labelRect.height >= minTargetPx);
        const isInteractive =
          !isInlineLink && !coveredByLabel && !el.disabled &&
          el.matches("button, a[href], input:not([type='hidden']), [role='button'], [role='tab'], [role='option'], [role='switch']");
        if (isInteractive && (rect.width < minTargetPx || rect.height < minTargetPx)) {
          b.tinyTargets.push({ element: DomGeometryAuditor._describe(el), width: Math.round(rect.width * 10) / 10, height: Math.round(rect.height * 10) / 10 });
        }

        if (isMobile && (tag === "input" || tag === "textarea") && el.getAttribute("type") !== "hidden") {
          const fs = parseFloat(style.fontSize || "16");
          if (fs < 16) b.iosZoomInputs.push({ element: DomGeometryAuditor._describe(el), fontSizePx: fs });
        }
        if (isMobile && tag === "table") {
          const thCount = el.querySelectorAll("thead th").length;
          if (thCount >= 4 && el.scrollWidth > vw * 1.12) {
            b.unadaptedWideTables.push({ element: DomGeometryAuditor._describe(el), columns: thCount, scrollWidth: Math.round(el.scrollWidth), viewportWidth: vw });
          }
        }
        if (el.matches(surfaceSelector)) {
          const rad = style.borderRadius || "0px";
          if (!b.surfaceRadii[rad]) b.surfaceRadii[rad] = [];
          if (b.surfaceRadii[rad].length < 8) b.surfaceRadii[rad].push(DomGeometryAuditor._describe(el));
        }
        if (tag === "textarea" && !el.dataset.rawTextareaAllowed) {
          const meta = `${el.id} ${el.name} ${el.placeholder} ${el.getAttribute("aria-label") || ""}`;
          const val = (el.value || "").trim();
          if (rawListHintRe.test(meta) || (/^\S+\.\S+\n\S+/m.test(val) && !/\s/.test(val.split("\n")[0]))) {
            b.rawListTextareas.push({ element: DomGeometryAuditor._describe(el), meta: meta.trim().slice(0, 80) });
          }
        }
        if (el.children.length === 0) {
          const txt = (el.textContent || "").trim();
          if (txt.length > 3 && txt.length < 40 && enumLeakRe.test(txt)) b.enumLeaks.push({ element: DomGeometryAuditor._describe(el), text: txt });
        }
        if (el.matches("button, [role='button']") && el.children.length === 1) {
          const child = el.firstElementChild;
          if (child && child.tagName.toLowerCase() === "svg") {
            const cr = child.getBoundingClientRect();
            if (cr.width > 0 && cr.height > 0) {
              const topGap = cr.top - rect.top, bottomGap = rect.bottom - cr.bottom;
              const leftGap = cr.left - rect.left, rightGap = rect.right - cr.right;
              if (Math.abs(topGap - bottomGap) > maxInsetDeltaPx || Math.abs(leftGap - rightGap) > maxInsetDeltaPx) {
                b.asymmetricInsets.push({ element: DomGeometryAuditor._describe(el), insets: { top: Math.round(topGap * 10) / 10, bottom: Math.round(bottomGap * 10) / 10, left: Math.round(leftGap * 10) / 10, right: Math.round(rightGap * 10) / 10 } });
              }
            }
          }
        }
      }
    }

    static _auditInteractionErgonomics(vw, vh, options, overlaysOut, deadZonesOut) {
      const seenPanels = new Set();
      const candidates = Array.from(document.querySelectorAll(TRANSIENT_MENU_SELECTOR));
      try { candidates.push(...document.querySelectorAll("[popover]:popover-open")); } catch (_e) {}
      const hdrRoots = document.querySelectorAll("header, nav, [role='banner'], .topbar, .navbar");
      for (const hdr of hdrRoots) {
        if (!(hdr instanceof HTMLElement) || !DomGeometryAuditor._isVisible(hdr)) continue;
        const hr = hdr.getBoundingClientRect();
        for (const trig of hdr.querySelectorAll("[aria-expanded='true']")) {
          if (!(trig instanceof HTMLElement) || !DomGeometryAuditor._isVisible(trig)) continue;
          const ctrlId = (trig.getAttribute("aria-controls") || "").trim();
          const linked = ctrlId ? document.getElementById(ctrlId) : null;
          if (linked instanceof HTMLElement) candidates.push(linked);
          else if (trig.nextElementSibling instanceof HTMLElement) candidates.push(trig.nextElementSibling);
        }
        if (hr.height <= 110) {
          for (const box of hdr.querySelectorAll("div, ul, section")) {
            if (!(box instanceof HTMLElement) || !DomGeometryAuditor._isVisible(box)) continue;
            const bs = getComputedStyle(box), br = box.getBoundingClientRect();
            if ((bs.position !== "absolute" && bs.position !== "fixed") || br.bottom <= hr.bottom + 24 || br.width < 100 || br.width > 400) continue;
            const actions = Array.from(box.querySelectorAll("a[href], button, [role='menuitem']")).filter((a) => a instanceof HTMLElement && DomGeometryAuditor._isVisible(a));
            const tops = actions.map((a) => a.getBoundingClientRect().top);
            if (actions.length >= 3 && Math.max(...tops) - Math.min(...tops) >= 44) candidates.push(box);
          }
        }
      }

      if (!options.allowOpenMenu) {
        for (const panel of candidates) {
          if (!(panel instanceof HTMLElement) || seenPanels.has(panel) || !DomGeometryAuditor._isVisible(panel)) continue;
          if (panel.dataset.persistentMenuAllowed || panel.matches(MODAL_SELECTOR) || panel.closest(MODAL_SELECTOR)) continue;
          if (panel.closest("[aria-hidden='true'], [inert]")) continue;
          const ps = getComputedStyle(panel), pr = panel.getBoundingClientRect();
          if (ps.pointerEvents === "none" || pr.right <= 4 || pr.left >= vw - 4 || pr.bottom <= 4 || pr.top >= vh - 4) continue;
          let effOpacity = 1;
          for (let cur = panel; cur instanceof HTMLElement; cur = cur.parentElement) {
            effOpacity *= Number(getComputedStyle(cur).opacity || "1");
          }
          if (effOpacity < 0.12) continue;
          let isPopoverOpen = false;
          try { isPopoverOpen = panel.matches(":popover-open"); } catch (_e) {}
          const isFloating = ps.position === "absolute" || ps.position === "fixed" || isPopoverOpen;
          if (!isFloating) {
            if (panel.closest("aside, [class*='sidebar'], [class*='sidenav'], [class*='side-nav'], [class*='docs-nav'], [role='tree']")) continue;
            const navEl = panel.closest("nav");
            if (navEl && !navEl.closest("header, .topbar, .navbar") && vw >= 768) {
              const nr = navEl.getBoundingClientRect();
              if (nr.width <= 380 && nr.height >= vh * 0.45) continue;
            }
          }
          const isExplicitMenu = isPopoverOpen || panel.matches("[role='menu'], .dropdown-menu, .submenu, .sub-menu, [data-dropdown-menu], [data-submenu]");
          if ((isFloating || isExplicitMenu) && pr.width >= 96 && pr.width <= vw * 0.88 && pr.height >= 44) {
            seenPanels.add(panel);
            overlaysOut.push({ element: DomGeometryAuditor._describe(panel), widthPx: Math.round(pr.width), heightPx: Math.round(pr.height), reason: "open-transient-menu" });
          }
        }
        const hasScrollLockMarker = document.body.classList.contains("modal-open") || document.documentElement.classList.contains("modal-open") || document.body.dataset.scrollLocked === "true";
        if (hasScrollLockMarker && !Array.from(document.querySelectorAll(MODAL_SELECTOR)).some((m) => m instanceof HTMLElement && DomGeometryAuditor._isVisible(m))) {
          overlaysOut.push({ element: "body", reason: "orphaned-scroll-lock" });
        }
      }

      const menuRoots = document.querySelectorAll("[role='menu'], .dropdown-menu, .submenu, .sub-menu, [data-dropdown-menu], [data-submenu], header details[open], nav details[open]");
      const seenRows = new Set();
      const rowSelfClickableSel = "a, button, [role='menuitem'], [role='option'], [role='tab'], [role='treeitem'], [onclick], [hx-get], [hx-post]";
      for (const root of menuRoots) {
        if (!(root instanceof HTMLElement) || !DomGeometryAuditor._isVisible(root)) continue;
        for (const row of root.querySelectorAll("li, [role='presentation'], .menu-item, .dropdown-item")) {
          if (!(row instanceof HTMLElement) || seenRows.has(row) || !DomGeometryAuditor._isVisible(row)) continue;
          if (row.matches(rowSelfClickableSel) || row.dataset.deadZoneAllowed || row.querySelector("input, select, textarea")) continue;
          if (row.tabIndex >= 0 && getComputedStyle(row).cursor === "pointer") continue;
          const rr = row.getBoundingClientRect();
          if (rr.width < 110 || rr.height < 28 || rr.height > 72) continue;
          const ctrls = Array.from(row.querySelectorAll("a[href], button, [role='menuitem']")).filter((c) => c instanceof HTMLElement && DomGeometryAuditor._isVisible(c));
          if (ctrls.length !== 1) continue;
          const rowTxt = (row.innerText || row.textContent || "").replace(/\s+/g, " ").trim();
          const ctrlTxt = (ctrls[0].innerText || ctrls[0].textContent || "").replace(/\s+/g, " ").trim();
          if (!rowTxt || rowTxt.length > ctrlTxt.length + 2) continue;
          const cr = ctrls[0].getBoundingClientRect();
          if (cr.width < rr.width * 0.65 || cr.height < rr.height * 0.58) {
            seenRows.add(row);
            deadZonesOut.push({ row: DomGeometryAuditor._describe(row), target: DomGeometryAuditor._describe(ctrls[0]), rowWidthPx: Math.round(rr.width), targetWidthPx: Math.round(cr.width) });
          }
        }
      }
    }

    static _visibleRect(el, vw, vh) {
      const r = el.getBoundingClientRect(), maxR = Math.min(vw, document.documentElement.clientWidth || vw), maxB = Math.min(vh, document.documentElement.clientHeight || vh);
      let l = Math.max(0, r.left), t = Math.max(0, r.top), rt = Math.min(maxR, r.right), bt = Math.min(maxB, r.bottom);
      for (let cur = el; cur && cur !== document.body && cur !== document.documentElement; cur = cur.parentElement) {
        if (getComputedStyle(cur).position === "fixed") break;
        const p = cur.parentElement;
        if (!p || p === document.body || p === document.documentElement) break;
        const ps = getComputedStyle(p), pr = (ps.overflowX !== "visible" || ps.overflowY !== "visible") ? p.getBoundingClientRect() : null;
        if (pr && ps.overflowX !== "visible") { l = Math.max(l, pr.left); rt = Math.min(rt, pr.right); }
        if (pr && ps.overflowY !== "visible") { t = Math.max(t, pr.top); bt = Math.min(bt, pr.bottom); }
        if (rt <= l || bt <= t) return null;
      }
      return rt > l && bt > t ? { left: l, top: t, right: rt, bottom: bt, width: rt - l, height: bt - t } : null;
    }

    static _auditOverlayOcclusion(vw, vh, out) {
      const overlays = [], modalSel = "dialog[open], [aria-modal='true'], .drawer, [data-drawer], .bottom-sheet";
      const isBarBox = (box, cr, pos) => cr.width >= vw * 0.85 || (cr.height <= 180 && cr.width >= Math.min(vw * 0.72, Math.max(280, ((box.parentElement && box.parentElement.getBoundingClientRect().width) || vw) * 0.85)) && (pos === "sticky" || box.matches("header, nav, [role='banner'], [role='navigation'], [role='tablist'], .topbar, .navbar")));
      for (const el of document.querySelectorAll("*")) {
        if (!(el instanceof HTMLElement) || el.dataset.overlayOcclusionAllowed || !DomGeometryAuditor._isVisible(el)) continue;
        const s = getComputedStyle(el);
        if ((s.position !== "fixed" && s.position !== "sticky") || el.matches(TRANSIENT_MENU_SELECTOR) || el.closest(TRANSIENT_MENU_SELECTOR)) continue;
        const r = el.getBoundingClientRect();
        if ((s.pointerEvents !== "none" && r.width >= vw * 0.85 && r.height >= vh * 0.85) || el.matches(modalSel)) return;
        if (s.pointerEvents !== "none") {
          if (r.width >= 24 && r.height >= 20) overlays.push({ root: el, box: el, rect: r, isBar: isBarBox(el, r, s.position) });
        } else {
          for (const ch of el.querySelectorAll("*")) {
            if (!(ch instanceof HTMLElement) || !DomGeometryAuditor._isVisible(ch)) continue;
            const cs = getComputedStyle(ch), ps = ch.parentElement ? getComputedStyle(ch.parentElement) : null, cr = ch.getBoundingClientRect();
            if ((cs.pointerEvents !== "none" && cr.width >= vw * 0.85 && cr.height >= vh * 0.85) || ch.matches(modalSel)) return;
            if (ch.dataset.overlayOcclusionAllowed || ch.matches(TRANSIENT_MENU_SELECTOR) || ch.closest(TRANSIENT_MENU_SELECTOR)) continue;
            if (cs.pointerEvents !== "none" && (!ps || ps.pointerEvents === "none") && cr.width >= 24 && cr.height >= 20) overlays.push({ root: el, box: ch, rect: cr, isBar: isBarBox(ch, cr, cs.position) });
          }
        }
      }
      if (!overlays.length) return;
      const ctrlSel = "button, a[href], input:not([type='hidden']), select, textarea, [role='button'], [role='tab'], [role='switch']";
      const targets = Array.from(document.querySelectorAll(`${ctrlSel}, img, [class*='avatar'], [data-avatar]`));
      const seen = new Set(), docScrollable = document.documentElement.scrollHeight > vh + 4;
      for (const tgt of targets) {
        if (!(tgt instanceof HTMLElement) || seen.has(tgt) || tgt.dataset.overlayOcclusionAllowed || !DomGeometryAuditor._isVisible(tgt) || tgt.closest("[aria-hidden='true'], [inert]")) continue;
        const tag = tgt.tagName.toLowerCase(), tr = tgt.getBoundingClientRect(), isCtrl = tgt.matches(ctrlSel);
        if ((tag === "img" && (tr.width < 24 || tr.height < 24 || tr.width > 220 || tr.height > 220)) || (tag === "a" && tr.width > 360 && tr.height > 180)) continue;
        if (!isCtrl && tag !== "img" && (tr.width < 24 || tr.height < 24 || tr.width > 160 || tr.height > 160 || tgt.querySelector("img, button, a[href], input, select, textarea"))) continue;
        const vr = DomGeometryAuditor._visibleRect(tgt, vw, vh);
        if (!vr) continue;
        let hasScrollAnc = false, hasScrolledAnc = false;
        for (let p = tgt.parentElement; p && p !== document.body && p !== document.documentElement; p = p.parentElement) {
          const oy = getComputedStyle(p).overflowY;
          if ((oy === "auto" || oy === "scroll") && p.scrollHeight > p.clientHeight + 4) { hasScrollAnc = true; if (p.scrollTop > 4) hasScrolledAnc = true; }
        }
        const scrolled = window.scrollY > 4 || hasScrolledAnc, scrollableFeed = docScrollable || hasScrollAnc;
        for (const ov of overlays) {
          if (ov.root.contains(tgt) || tgt.contains(ov.root)) continue;
          if (ov.isBar && !((!scrolled && ov.rect.top <= 96 && ov.rect.bottom <= 220) || (!scrollableFeed && ov.rect.bottom >= vh - 24 && ov.rect.top >= vh - 160))) continue;
          const ix0 = Math.max(ov.rect.left, vr.left), iy0 = Math.max(ov.rect.top, vr.top), ix1 = Math.min(ov.rect.right, vr.right), iy1 = Math.min(ov.rect.bottom, vr.bottom);
          const iw = ix1 - ix0, ih = iy1 - iy0;
          if (iw < 6 || ih < 6 || iw * ih < Math.min(180, vr.width * vr.height * 0.15)) continue;
          const hit = document.elementFromPoint((ix0 + ix1) / 2, (iy0 + iy1) / 2);
          if (hit && (ov.box === hit || ov.box.contains(hit) || ov.root.contains(hit)) && !tgt.contains(hit)) {
            seen.add(tgt);
            out.push({ overlay: DomGeometryAuditor._describe(ov.box), occluded: DomGeometryAuditor._describe(tgt), overlapPx: `${Math.round(iw)}x${Math.round(ih)}` });
            break;
          }
        }
      }
    }

    static _auditDesktopProportions(vw, isMobile, out) {
      if (isMobile || vw < 1024) return;
      const nonAncestors = Array.from(document.querySelectorAll("main > *, section, [class*='hero'], [class*='profile'], [class*='summary']")).filter((el) => {
        if (!(el instanceof HTMLElement) || !DomGeometryAuditor._isVisible(el) || el.closest(`header, nav, footer, ${MODAL_SELECTOR}`)) return false;
        const r = el.getBoundingClientRect();
        return r.height >= 44 && r.height <= 640 && r.width >= 880 && r.width < vw * 0.96;
      });

      for (const panel of document.querySelectorAll("section, article, .panel, [class*='composer'], [class*='workspace'], [class*='editor']")) {
        if (!(panel instanceof HTMLElement) || !DomGeometryAuditor._isVisible(panel)) continue;
        if (panel.closest(`form, ${MODAL_SELECTOR}, .popover, header, nav, aside, footer`)) continue;
        const pr = panel.getBoundingClientRect();
        if (pr.width <= 200 || pr.width > 520 || pr.height < 220) continue;

        const hasMultiColGrid = Array.from(panel.querySelectorAll("div, section, fieldset")).slice(0, 80).some((node) => {
          if (!(node instanceof HTMLElement)) return false;
          const gs = getComputedStyle(node);
          return gs.display === "grid" && (gs.gridTemplateColumns || "").trim().split(/\s+/).length >= 2;
        });
        const mainEl = panel.closest("main");
        const mr = mainEl ? mainEl.getBoundingClientRect() : null;
        const centered = Math.abs(pr.left - (vw - pr.right)) <= 72 || Boolean(mr && Math.abs((pr.left - mr.left) - (mr.right - pr.right)) <= 72);
        if (!hasMultiColGrid && Boolean(panel.querySelector("form")) && pr.width >= 440 && centered) continue;

        const siblingAnchorMax = nonAncestors.reduce((mx, a) => (a === panel || a.contains(panel) || panel.contains(a) ? mx : Math.max(mx, a.getBoundingClientRect().width)), 0);
        if (siblingAnchorMax < 880 || pr.width / siblingAnchorMax >= 0.62) continue;

        const controls = Array.from(panel.querySelectorAll("input:not([type='hidden']), textarea, select, button, [role='switch'], [role='combobox']")).filter((c) => c instanceof HTMLElement && DomGeometryAuditor._isVisible(c));
        if (hasMultiColGrid || controls.some((c) => c.tagName.toLowerCase() === "textarea") || controls.length >= 5) {
          out.push({ element: DomGeometryAuditor._describe(panel), panelWidthPx: Math.round(pr.width), surroundingWidthPx: Math.round(siblingAnchorMax), viewportWidth: vw, controls: controls.length });
        }
      }
    }

    static _auditDesktopMobilePrompts(vw, isMobile, out) {
      if (isMobile || vw < 1024 || (window.matchMedia && window.matchMedia("(pointer: coarse)").matches)) return;
      const phraseRe = /\b(?:add\s+to\s+(?:your\s+)?home\s+screen|for\s+full[- ]?screen\s+one[- ]?tap\s+access)\b|\u043d\u0430\s+\u044d\u043a\u0440\u0430\u043d\s+\u0434\u043e\u043c\u043e\u0439/i;
      const installBtnRe = /^install\s+(?:the\s+)?app$/i;
      for (const el of document.querySelectorAll("button, a, [role='button'], [data-pwa-install], [data-pwa-install-wrap], div, section, aside")) {
        if (!(el instanceof HTMLElement) || !DomGeometryAuditor._isVisible(el)) continue;
        const r = el.getBoundingClientRect();
        if (r.width > 960 || r.height > 220) continue;
        const txt = (el.innerText || el.textContent || "").trim().replace(/\s+/g, " ");
        if (!txt || txt.length > 220) continue;
        const isExplicitPwa = el.matches("[data-pwa-install], [data-pwa-install-wrap]");
        if (phraseRe.test(txt) || installBtnRe.test(txt) || (isExplicitPwa && /install|home\s*screen/i.test(txt))) {
          if (el.parentElement && el.parentElement.closest("[data-pwa-install-wrap]")) continue;
          out.push({ element: DomGeometryAuditor._describe(el), text: txt.slice(0, 120) });
        }
      }
    }

    static _auditFormActionBalance(out) {
      const seenRows = new Set();
      for (const form of document.querySelectorAll("form")) {
        if (!(form instanceof HTMLElement) || !DomGeometryAuditor._isVisible(form) || form.closest(`${MODAL_SELECTOR}, header, nav, aside, footer, table`)) continue;
        const textInputs = Array.from(form.querySelectorAll("input:not([type='hidden']):not([type='checkbox']):not([type='radio'])")).filter((i) => i instanceof HTMLElement && DomGeometryAuditor._isVisible(i));
        if (!textInputs.length) continue;
        const maxInputW = Math.max(...textInputs.map((i) => i.getBoundingClientRect().width));
        if (maxInputW < 320) continue;

        const candidates = Array.from(form.querySelectorAll("div, footer"));
        if (form.nextElementSibling instanceof HTMLElement) candidates.push(form.nextElementSibling);
        const formRect = form.getBoundingClientRect();
        for (const row of candidates) {
          if (!(row instanceof HTMLElement) || seenRows.has(row) || !DomGeometryAuditor._isVisible(row)) continue;
          if (row.closest("form") && row.closest("form") !== form) continue;
          const rr = row.getBoundingClientRect();
          if (rr.width < 320 || rr.width > 580 || rr.height > 96) continue;
          const btns = Array.from(row.querySelectorAll("button, a[href], [role='button']")).filter((b) => b instanceof HTMLElement && DomGeometryAuditor._isVisible(b) && b.parentElement === row);
          if (btns.length < 1 || btns.length > 2) continue;
          const nonBtnKids = Array.from(row.children).filter((ch) => ch instanceof HTMLElement && DomGeometryAuditor._isVisible(ch) && !btns.includes(ch));
          const rowText = (row.innerText || row.textContent || "").replace(/\s+/g, " ").trim();
          const btnText = btns.map((b) => (b.innerText || b.textContent || "").replace(/\s+/g, " ").trim()).join(" ");
          if (nonBtnKids.length > 0 || rowText.length > btnText.length + 4) continue;
          const minLeft = Math.min(...btns.map((b) => b.getBoundingClientRect().left));
          const maxRight = Math.max(...btns.map((b) => b.getBoundingClientRect().right));
          const minBtnW = btns.length >= 2 ? 64 : 80;
          const flushRight = Math.abs(rr.right - maxRight) <= 24 || Math.abs(formRect.right - maxRight) <= 48;
          if (flushRight && btns.every((b) => { const bw = b.getBoundingClientRect().width; return bw >= minBtnW && bw <= 240; })) continue;
          const btnWidthSum = btns.reduce((s, b) => s + b.getBoundingClientRect().width, 0);
          if (minLeft - rr.left > rr.width * 0.44 && btnWidthSum < maxInputW * 0.68) {
            seenRows.add(row);
            out.push({ row: DomGeometryAuditor._describe(row), leftGapPx: Math.round(minLeft - rr.left), rowWidthPx: Math.round(rr.width) });
          }
        }
      }
    }

    static _auditFormControlPsychology(vw, isMobile, controlsOut, buttonsOut, labelsOut) {
      if (isMobile || vw < 768) return;
      const shortNumericFieldRe = /(?:^|[\s._-])(?:height|weight|age|zip|postal|cvv|cvc|otp|pin|price|rate|amount|fee|qty|quantity|port)(?:$|[\s._-])/i;
      const dayOrYearFieldRe = /(?:^|[\s._-])(?:birth_?day|dob_?day|day|birth_?year|dob_?year|year)(?:$|[\s._-])/i;
      const monthFieldRe = /(?:^|[\s._-])(?:birth_?month|dob_?month|month)(?:$|[\s._-])/i;
      if (vw >= 1024) {
        const ctrlSel = "input:not([type='hidden']):not([type='checkbox']):not([type='radio']):not([type='range']):not([type='file']):not([type='submit']):not([type='button']):not([type='reset']), select, [role='combobox'], [aria-haspopup='listbox']";
        for (const el of document.querySelectorAll(ctrlSel)) {
          if (!(el instanceof HTMLElement) || !DomGeometryAuditor._isVisible(el) || el.dataset.wideInputAllowed || DomGeometryAuditor._isSearchControl(el)) continue;
          const r = el.getBoundingClientRect();
          if (r.width > 660) {
            controlsOut.push({ element: DomGeometryAuditor._describe(el), widthPx: Math.round(r.width), maxPx: 660 });
            continue;
          }
          const modalEl = el.closest(MODAL_SELECTOR);
          if (modalEl && modalEl.getBoundingClientRect().width <= 480) {
            const modalCtrls = Array.from(modalEl.querySelectorAll(ctrlSel)).filter((c) => c instanceof HTMLElement && DomGeometryAuditor._isVisible(c));
            if (modalCtrls.length <= 2) continue;
          }
          const meta = DomGeometryAuditor._controlFieldMeta(el);
          const itype = (el.getAttribute("type") || "").toLowerCase(), imode = (el.getAttribute("inputmode") || "").toLowerCase();
          const maxLen = Number(el.getAttribute("maxlength") || 0);
          const isShortNumeric = itype === "number" || imode === "numeric" || imode === "decimal" || (maxLen > 0 && maxLen <= 8) || shortNumericFieldRe.test(meta);
          if (dayOrYearFieldRe.test(meta) && r.width > 240) controlsOut.push({ element: DomGeometryAuditor._describe(el), widthPx: Math.round(r.width), maxPx: 240 });
          else if (monthFieldRe.test(meta) && r.width > 300) controlsOut.push({ element: DomGeometryAuditor._describe(el), widthPx: Math.round(r.width), maxPx: 300 });
          else if (isShortNumeric && r.width > 330) controlsOut.push({ element: DomGeometryAuditor._describe(el), widthPx: Math.round(r.width), maxPx: 330 });
        }

        const btnSel = "button, input[type='submit'], input[type='button'], a[class*='btn'], a[class*='button'], [role='button']";
        for (const b of document.querySelectorAll(btnSel)) {
          if (!(b instanceof HTMLElement) || !DomGeometryAuditor._isVisible(b) || b.dataset.wideButtonAllowed) continue;
          if (b.closest(`${MODAL_SELECTOR}, .popover, header, nav, aside, table`)) continue;
          if (b.hasAttribute("aria-expanded") || b.hasAttribute("aria-haspopup") || b.querySelector("input[type='file']")) continue;
          if (b.matches("[role='tab'], [role='menuitem'], [role='option'], [role='switch'], [role='combobox']")) continue;
          const br = b.getBoundingClientRect();
          if (br.width <= 420 || br.height < 34 || br.height > 68) continue;
          const txt = (b.innerText || b.value || b.textContent || "").trim().replace(/\s+/g, " ");
          const bTag = b.tagName.toLowerCase();
          if (bTag !== "button" && bTag !== "input" && /\b(?:drop|upload|search|cmd\s*\+\s*k|\u2318k)\b/i.test(`${b.className} ${txt}`)) continue;
          if (txt.length > 0 && txt.length <= 48) buttonsOut.push({ element: DomGeometryAuditor._describe(b), widthPx: Math.round(br.width), text: txt });
        }
      }
      DomGeometryAuditor._auditDivorcedLabelHints(labelsOut);
    }

    static _auditDivorcedLabelHints(labelsOut) {
      const seenNodes = new Set();
      const counterRe = /^\d+\s*(?:\/|of)\s*\d+$/i;
      const toggleTargetSel = "input[type='checkbox'], input[type='radio'], [role='switch'], [role='checkbox'], [role='radio']";
      for (const lbl of document.querySelectorAll("label, .form-label, [class*='form-label'], [class*='field-label'], [class*='input-label']")) {
        if (!(lbl instanceof HTMLElement) || !DomGeometryAuditor._isVisible(lbl) || lbl.closest("[role='radiogroup']")) continue;
        if (lbl.querySelector("input, select, textarea, button, [role='switch'], [role='combobox']")) continue;
        const forId = lbl.getAttribute("for");
        const forEl = forId ? document.getElementById(forId) : null;
        if (forEl && forEl.matches(toggleTargetSel)) continue;
        const parent = lbl.parentElement;
        if (parent && parent.getBoundingClientRect().height <= 56 && parent.querySelector(toggleTargetSel)) continue;

        const lr = lbl.getBoundingClientRect();
        const nestedHint = Array.from(lbl.querySelectorAll("small, span, em")).filter((c) => c instanceof HTMLElement && c.parentElement === lbl && DomGeometryAuditor._isVisible(c) && !c.querySelector("a, button")).pop();
        if (nestedHint && lr.width >= 260 && lr.height <= 44 && !seenNodes.has(lbl)) {
          const hintTxt = (nestedHint.textContent || "").trim();
          if (hintTxt && !counterRe.test(hintTxt) && !/count|limit/i.test(nestedHint.className || "")) {
            const hr = nestedHint.getBoundingClientRect();
            if (hr.right >= lr.right - 24) {
              const fullTxt = (lbl.innerText || lbl.textContent || "").trim().replace(/\s+/g, " ");
              const titleRight = DomGeometryAuditor._measurePrefixRight(lbl, nestedHint, lr, fullTxt, hintTxt);
              if (hr.left - titleRight > 180) {
                seenNodes.add(lbl);
                labelsOut.push({ element: DomGeometryAuditor._describe(lbl), gapPx: Math.round(hr.left - titleRight), text: fullTxt.slice(0, 80) });
              }
            }
          }
          continue;
        }
        if (!parent || seenNodes.has(parent) || parent.children.length !== 2 || parent.children[0] !== lbl) continue;
        const sib = parent.children[1];
        if (!(sib instanceof HTMLElement) || !sib.matches("small, span, em") || !DomGeometryAuditor._isVisible(sib) || sib.querySelector("a, button")) continue;
        const pr = parent.getBoundingClientRect(), hr = sib.getBoundingClientRect(), sibTxt = (sib.textContent || "").trim();
        if (pr.width < 260 || pr.height > 44 || Math.abs(hr.top - lr.top) > 14 || hr.right < pr.right - 24) continue;
        if (!sibTxt || counterRe.test(sibTxt) || /count|limit/i.test(sib.className || "")) continue;
        if (hr.left - lr.right > 180) {
          seenNodes.add(parent);
          labelsOut.push({ element: DomGeometryAuditor._describe(parent), gapPx: Math.round(hr.left - lr.right), text: (parent.innerText || parent.textContent || "").trim().replace(/\s+/g, " ").slice(0, 80) });
        }
      }
    }

    static _measurePrefixRight(lbl, hintEl, lr, fullTxt, hintTxt) {
      try {
        const range = document.createRange(); range.setStart(lbl, 0); range.setEndBefore(hintEl);
        const tr = range.getBoundingClientRect(); if (tr.width > 0) return tr.right;
      } catch (_e) {}
      return lr.left + Math.max(1, fullTxt.length - hintTxt.length) * (parseFloat(getComputedStyle(lbl).fontSize || "14") * 0.62);
    }

    static _isSearchControl(el) {
      if (el.closest("header, nav, [role='banner'], [role='search']")) return true;
      for (let d = 0, cur = el.parentElement; cur && d < 3; d++, cur = cur.parentElement) {
        const cls = typeof cur.className === "string" ? cur.className : "";
        if (/\bsearch(?:[-_ ]?(?:bar|box|input|field|wrap))?\b/i.test(cls) && cur.getBoundingClientRect().height <= 80) return true;
      }
      if ((el.getAttribute("type") || "").toLowerCase() === "search" || el.getAttribute("role") === "searchbox") return true;
      const nm = (el.getAttribute("name") || "").toLowerCase();
      if (nm === "q" || nm === "query" || nm === "search" || nm === "filter" || nm === "keywords") return true;
      return SEARCH_INPUT_HINT_RE.test(`${el.id} ${typeof el.className === "string" ? el.className : ""} ${el.getAttribute("placeholder") || ""} ${el.getAttribute("aria-label") || ""}`.trim());
    }

    static _controlFieldMeta(el) {
      const sibHidden = el.parentElement ? el.parentElement.querySelector("input[type='hidden']") : null;
      const sibMeta = sibHidden ? `${sibHidden.getAttribute("name") || ""} ${sibHidden.id || ""}` : "";
      const ariaLbl = el.getAttribute("aria-label") || "";
      const labelledById = (el.getAttribute("aria-labelledby") || "").trim().split(/\s+/)[0];
      const labelledByEl = labelledById ? document.getElementById(labelledById) : null;
      let labelText = labelledByEl ? (labelledByEl.textContent || "").trim() : "";
      if (!labelText && el.id) {
        const explicitLbl = Array.from(document.querySelectorAll("label[for]")).find((l) => l.getAttribute("for") === el.id);
        if (explicitLbl) labelText = (explicitLbl.textContent || "").trim();
      }
      if (!labelText && el.parentElement && el.previousElementSibling && el.previousElementSibling.matches("label, .form-label, [class*='label']")) {
        labelText = (el.previousElementSibling.textContent || "").trim();
      }
      const cleanLabel = EXACT_SHORT_LABEL_RE.test(labelText) ? labelText.replace(/\([^)]*\)|\*/g, " ") : "";
      const cleanAria = EXACT_SHORT_LABEL_RE.test(ariaLbl.trim()) ? ariaLbl : "";
      return `${el.getAttribute("name") || ""} ${el.id || ""} ${sibMeta} ${cleanAria} ${cleanLabel}`.replace(/([a-z0-9])([A-Z])/g, "$1_$2");
    }

    static _auditFonts(failedOut) {
      let loadedCount = 0;
      if (document.fonts && typeof document.fonts.forEach === "function") {
        document.fonts.forEach((f) => { if (f.status === "loaded") loadedCount += 1; else if (f.status === "error") failedOut.push({ family: f.family, status: f.status }); });
      }
      const h1 = document.querySelector("h1"), h1Style = h1 ? getComputedStyle(h1) : null, bodyStyle = getComputedStyle(document.body);
      return { bodyFont: bodyStyle.fontFamily, bodySize: bodyStyle.fontSize, h1Font: h1Style ? h1Style.fontFamily : null, h1Size: h1Style ? h1Style.fontSize : null, loadedFaces: loadedCount };
    }

    static _auditHeaderSymmetry(out, orphanedOut, maxDriftPx) {
      const signOutRe = /^(?:sign\s*out|log\s*out|\u0432\u044b\u0439\u0442\u0438|\u05d4\u05ea\u05e0\u05ea\u05e7)$/i;
      for (const hdr of document.querySelectorAll("header, [role='banner'], .topbar, .app-header, .navbar")) {
        if (!(hdr instanceof HTMLElement) || !DomGeometryAuditor._isVisible(hdr)) continue;
        const signOutEl = Array.from(hdr.querySelectorAll("button, a")).find((c) => c instanceof HTMLElement && DomGeometryAuditor._isVisible(c) && signOutRe.test((c.textContent || "").trim()));
        if (signOutEl) {
          const hasIdentityEl = Boolean(hdr.querySelector("[data-user-identity], .avatar, .user-chip, .user-name, .user-menu, .account-menu"));
          if (!hasIdentityEl && !/@\S+\.\S+/.test(hdr.innerText || "")) {
            const sr = signOutEl.getBoundingClientRect();
            const nearbyIdentity = Array.from(hdr.querySelectorAll("span, div, button, strong")).some((n) => {
              if (!(n instanceof HTMLElement) || n === signOutEl || n.contains(signOutEl) || !DomGeometryAuditor._isVisible(n) || n.children.length > 0) return false;
              const txt = (n.textContent || "").trim();
              return Math.abs(n.getBoundingClientRect().right - sr.left) < 220 && txt.length >= 2 && txt.length <= 40 && !/paused|sync|utc|online/i.test(txt);
            });
            if (!nearbyIdentity) orphanedOut.push({ header: DomGeometryAuditor._describe(hdr), signOutControl: DomGeometryAuditor._describe(signOutEl) });
          }
        }
        const kids = Array.from(hdr.children).filter((c) => c instanceof HTMLElement && DomGeometryAuditor._isVisible(c));
        if (kids.length !== 3) continue;
        const hr = hdr.getBoundingClientRect(), mr = kids[1].getBoundingClientRect();
        const drift = Math.round(((mr.left + mr.width / 2) - (hr.left + hr.width / 2)) * 10) / 10;
        if (Math.abs(drift) > maxDriftPx && mr.left > hr.left + hr.width * 0.2 && mr.right < hr.right - hr.width * 0.2) {
          out.push({ header: DomGeometryAuditor._describe(hdr), middleChild: DomGeometryAuditor._describe(kids[1]), driftPx: drift });
        }
      }
    }

    static _auditTabsAndSegments(unhighlightedOut, wrappedOut) {
      for (const grp of document.querySelectorAll("[role='tablist'], .tabs, .seg, .segmented, .filter-tabs, .segmented-control, .page-nav")) {
        if (!(grp instanceof HTMLElement) || !DomGeometryAuditor._isVisible(grp)) continue;
        const items = Array.from(grp.querySelectorAll("button, a, [role='tab']")).filter((el) => el instanceof HTMLElement && DomGeometryAuditor._isVisible(el) && el.parentElement === grp);
        if (items.length < 2) continue;
        const tops = items.map((el) => el.getBoundingClientRect().top);
        if (Math.max(...tops) - Math.min(...tops) > 8) wrappedOut.push({ group: DomGeometryAuditor._describe(grp), itemCount: items.length });
      const rgbs = items.map((el) => DomGeometryAuditor._parseRgb(getComputedStyle(el).backgroundColor)), textRgbs = items.map((el) => DomGeometryAuditor._parseRgb(getComputedStyle(el).color));
      const weights = items.map((el) => getComputedStyle(el).fontWeight || "400"), shadows = items.map((el) => getComputedStyle(el).boxShadow || "none"), borders = items.map((el) => getComputedStyle(el).borderBottomColor + getComputedStyle(el).borderColor);
        let maxBgDelta = 0, maxTextDelta = 0;
        for (let i = 1; i < rgbs.length; i++) {
          maxBgDelta = Math.max(maxBgDelta, DomGeometryAuditor._rgbDelta(rgbs[0], rgbs[i]));
          maxTextDelta = Math.max(maxTextDelta, DomGeometryAuditor._rgbDelta(textRgbs[0], textRgbs[i]));
        }
        if (maxBgDelta < 22 && !(maxTextDelta >= 35 && new Set(weights).size > 1) && new Set(shadows).size <= 1 && new Set(borders).size <= 1) {
          unhighlightedOut.push({ group: DomGeometryAuditor._describe(grp), itemCount: items.length, maxBgDelta: Math.round(maxBgDelta) });
        }
      }
    }

    static _auditKpiComprehension(out) {
      const selector = ".kpi, .kpi-card, .stat-card, .metric-card, .summary-card, [data-kpi], [data-stat-card]";
      const unitSet = new Set(["kb", "mb", "gb", "tb", "pb", "ms", "sec", "min", "hr", "hrs", "am", "pm", "utc"]);
      for (const card of document.querySelectorAll(selector)) {
        if (!(card instanceof HTMLElement) || !DomGeometryAuditor._isVisible(card) || card.dataset.compactKpiAllowed) continue;
        if (card.parentElement && card.parentElement.closest(selector)) continue;
        const raw = (card.innerText || "").trim().replace(/\s+/g, " ");
        if (!raw || !/\d/.test(raw)) continue;
        const words = (raw.match(/[A-Za-z\u0400-\u04FF\u0590-\u05FF]{2,}/g) || []).filter((w) => !unitSet.has(w.toLowerCase()));
        if (words.length < 3) out.push({ card: DomGeometryAuditor._describe(card), text: raw.slice(0, 80), explanatoryWords: words.length });
      }
    }

    static _parseRgb(str) {
      if (!str || str === "transparent") return [0, 0, 0, 0];
      const m = str.match(/rgba?\(\s*(\d+)[,\s]+(\d+)[,\s]+(\d+)(?:[,/\s]+([\d.]+))?/);
      if (m) { const a = m[4] !== undefined ? Number(m[4]) : 1; return [Number(m[1]) * a, Number(m[2]) * a, Number(m[3]) * a, a * 255]; }
      try {
        if (!DomGeometryAuditor._colorCtx) { const c = document.createElement("canvas"); c.width = 1; c.height = 1; DomGeometryAuditor._colorCtx = c.getContext("2d", { willReadFrequently: true }); }
        const ctx = DomGeometryAuditor._colorCtx;
        if (ctx) { ctx.clearRect(0, 0, 1, 1); ctx.fillStyle = str; ctx.fillRect(0, 0, 1, 1); const d = ctx.getImageData(0, 0, 1, 1).data, a = d[3] / 255; return [d[0] * a, d[1] * a, d[2] * a, d[3]]; }
      } catch (_e) {}
      return [0, 0, 0, 0];
    }

    static _rgbDelta(a, b) { return Math.abs(a[0] - b[0]) + Math.abs(a[1] - b[1]) + Math.abs(a[2] - b[2]) + Math.abs(a[3] - b[3]) * 0.5; }

    static _hasHorizontalScrollAncestor(el) {
      for (let cur = el.parentElement; cur && cur !== document.body && cur !== document.documentElement; cur = cur.parentElement) {
        const ox = getComputedStyle(cur).overflowX;
        if ((ox === "auto" || ox === "scroll") && cur.scrollWidth > cur.clientWidth + 1) return true;
      }
      return false;
    }

    static _isStyleHidden(el) {
      for (let cur = el; cur && cur instanceof HTMLElement; cur = cur.parentElement) {
        const s = getComputedStyle(cur);
        if (s.display === "none" || s.visibility === "hidden" || Number(s.opacity) === 0) return true;
      }
      return false;
    }

    static _isVisible(el) {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0 && !DomGeometryAuditor._isStyleHidden(el);
    }

    static _describe(el) {
      const id = el.id ? `#${el.id}` : "";
      const cls = typeof el.className === "string" && el.className.trim() ? "." + el.className.trim().split(/\s+/).slice(0, 2).join(".") : "";
      return `${el.tagName.toLowerCase()}${id}${cls}`;
    }
  }

  return DomGeometryAuditor.run();
})();
