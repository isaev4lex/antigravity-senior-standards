// Universal DOM Geometry, Cross-Engine Physics, Proportion & Interactive UX Auditor (1440px + 390px).
(() => {
const W = window, DOC = document, dEl = () => DOC.documentElement, bdy = () => DOC.body;
const HDR_SEL = "header, nav, [role='banner']", TOP_BAR = `${HDR_SEL}, .topbar, .navbar`, CODE_TBL = "pre, code, table", HID_SEL = "[aria-hidden='true'], [inert]";
const MODAL_SEL = "dialog, [role='dialog'], [role='alertdialog'], [aria-modal='true'], .modal, .drawer, [data-modal], [data-drawer], .bottom-sheet";
const MENU_ROOT = "[role='menu'], .dropdown-menu, .submenu, .sub-menu, [data-dropdown-menu], [data-submenu]";
const MENU_SEL = `${MENU_ROOT}, .account-dropdown, .user-dropdown, header details[open] > :not(summary), nav details[open] > :not(summary)`;
const TAB_GRP_SEL = "[role='tablist'], .tabs, .seg, .segmented, .filter-tabs, .segmented-control, .page-nav";
const KPI_SEL = ".kpi, .kpi-card, .stat-card, .metric-card, .summary-card, [data-kpi], [data-stat-card]";
const NOT_HID = ":not([type='hidden'])", TEXT_IN_SEL = `input${NOT_HID}:not([type='checkbox']):not([type='radio'])`, FRM_EL = "input, select, textarea";
const TOG_SEL = "input[type='checkbox'], input[type='radio'], [role='switch'], [role='checkbox'], [role='radio']";
const BTN_SEL = "button, a[href], [role='button']", ACT_SEL = `${BTN_SEL}, input${NOT_HID}, [role='tab']`;
const SHORT_LBL_RE = /^(?:birth\s+|dob\s+|expiry\s+|start\s+|end\s+|unit\s+|hourly\s+|total\s+)?(?:height|weight|age|zip(?:\s*code)?|postal(?:\s*code)?|cvv|cvc|otp|pin|price|rate|amount|fee|qty|quantity|port|day|month|year)(?:\s*\([^)]{1,12}\))?\s*\*?$/i;
const SEARCH_HINT_RE = /^(?:search|filter)\b|\bsearch[-_ ]?(?:bar|box|input|field|query)\b|\u043f\u043e\u0438\u0441\u043a|\u05d7\u05d9\u05e4\u05d5\u05e9/i;
const ATOMIC_BOX = new Set(["svg", "img", "video", "canvas", "picture", "audio", "input", "progress", "meter", "hr", "br"]);
const SKIP_VCLIP = new Set([...ATOMIC_BOX, "iframe", "textarea", "select"]);
const { max, min, abs, round: rnd } = Math, gcs = getComputedStyle, isEl = (n) => n instanceof HTMLElement, par = (n) => n && n.parentElement, dat = (n) => n.dataset;
const r1 = (v) => rnd(v * 10) / 10, low = (v) => String(v || "").toLowerCase(), tagOf = (n) => low(n && n.tagName), s20 = (a) => a.slice(0, 20), s25 = (a) => a.slice(0, 25);
const qsa = (r, s) => [...r.querySelectorAll(s)], qs = (r, s) => r.querySelector(s), qd = (s) => DOC.querySelectorAll(s), rc = (n) => n.getBoundingClientRect();
const mt = (n, s) => !!(n && n.matches && n.matches(s)), cl = (n, s) => (n && n.closest ? n.closest(s) : null), hasA = (n, k) => !!(n && n.hasAttribute && n.hasAttribute(k));
const attr = (n, k) => (n && n.getAttribute && n.getAttribute(k)) || "", ga = (n, k) => n.getAttribute(k), num = (v) => parseFloat(v || "0") || 0;
const oxOf = (s, d = "") => s.overflowX || s.overflow || d, oyOf = (s, d = "") => s.overflowY || s.overflow || d;
const isClip = (v) => v === "hidden" || v === "clip", isScr = (v) => v === "auto" || v === "scroll", isFlt = (p) => p === "absolute" || p === "fixed";
const hOv = (a, b) => min(a.right, b.right) - max(a.left, b.left), opVal = (s) => (s.opacity === "" || s.opacity == null ? 1 : +s.opacity);
const clsOf = (n) => (typeof n.className === "string" ? n.className : attr(n, "class")), rawTxt = (n) => (n.textContent || "").trim();
const txtOf = (n) => (n.innerText || n.textContent || "").replace(/\s+/g, " ").trim();
let A;
const vis = (n) => isEl(n) && A._vis(n), desc = (n) => A._dsc(n), qv = (r, s) => qsa(r, s).filter(vis);
const isRoot = (n) => !n || n === bdy() || n === dEl(), isActBtn = (b) => txtOf(b).length >= 2 && rc(b).width >= 44;
const ed = (n, o) => ({ element: desc(n), ...o });
const occ = (ov, tgt, overlapPx, reason) => (reason ? { overlay: desc(ov), occluded: typeof tgt === "string" ? tgt : desc(tgt), overlapPx, reason } : { overlay: desc(ov), occluded: desc(tgt), overlapPx });
const opOf = (n) => { let o = 1; for (let c = n; isEl(c); c = par(c)) o *= opVal(gcs(c)); return o; };
const hasSurf = (s) => A._rgb(s.backgroundColor)[3] > 5 || num(s.borderTopWidth) > 0 || num(s.borderBottomWidth) > 0 || !!(s.boxShadow && s.boxShadow !== "none");

class DomGeometryAuditor {
static run(opts = {}) {
const de = dEl(), bd = bdy(), vw = W.innerWidth, vh = W.innerHeight, mob = vw <= 640;
const sh = rnd(max(de.scrollHeight || 0, bd?.scrollHeight || 0, vh));
const minTgt = +opts.minTargetPx || (mob ? 40 : 32), maxInset = +opts.maxInsetDeltaPx || 2, maxDrift = +opts.maxHeaderCenterDriftPx || 6;
const b = { radii: {} }, L = (k) => b[k].length;
for (const k of "clip,tiny,asym,offVp,offHdr,unhiTab,wrapSeg,iosZoom,wideTbl,rawTa,enums,orphOut,kpi,sqz,pwa,orphBtn,ovCtrl,ovBtn,divLbl,ovMenu,deadRow,media,occl,fonts".split(",")) b[k] = [];
const ns = qv(DOC, "select").filter((el) => !dat(el).nativeSelectAllowed).map(desc);
const vvW = W.visualViewport?.width > 0 ? W.visualViewport.width : vw, sw0 = W.screen?.width || 0;
const effVw = mob ? rnd(min(vw, vvW, sw0 >= 320 && sw0 <= 640 ? sw0 : vw)) : vw, ovPx = max(0, rnd(max(de.scrollWidth || 0, vw) - effVw));
A._scan(effVw, mob, minTgt, maxInset, b);
A._hdrSym(b.offHdr, b.orphOut, maxDrift);
A._tabs(mob, b.unhiTab, b.wrapSeg);
A._kpi(b.kpi);
A._auditDesktopProportions(vw, mob, b.sqz);
A._pwa(vw, mob, b.pwa);
A._auditFormActionBalance(b.orphBtn);
A._auditFormControlPsychology(vw, mob, b.ovCtrl, b.ovBtn, b.divLbl);
A._auditInteractionErgonomics(vw, vh, opts, b.ovMenu, b.deadRow);
A._auditOverlayOcclusion(vw, vh, b.occl);
A._auditSearchPopovers(vw, vh, b.occl);
A._sibColl(b.occl);
return {
viewport: { width: vw, height: vh, scrollHeight: sh, dpr: W.devicePixelRatio, isMobile: mob }, fontSummary: A._auditFonts(b.fonts), pageHorizontalOverflowPx: ovPx,
nativeSelectCount: ns.length, clippedCount: L("clip"), offViewportCount: L("offVp"), tinyTargetCount: L("tiny"),
asymmetricInsetCount: L("asym"), offCenterHeaderCount: L("offHdr"), orphanedSignOutCount: L("orphOut"),
unhighlightedTabGroupCount: L("unhiTab"), wrappedSegmentedControlCount: L("wrapSeg"), iosZoomInputCount: L("iosZoom"),
unadaptedWideTableCount: L("wideTbl"), rawListTextareaCount: L("rawTa"), enumLeakCount: L("enums"),
unexplainedKpiCardCount: L("kpi"), squeezedWorkspaceCount: L("sqz"), desktopMobilePromptLeakCount: L("pwa"),
orphanedButtonRowCount: L("orphBtn"), oversizedFormControlCount: L("ovCtrl"), oversizedActionButtonCount: L("ovBtn"),
divorcedLabelHintCount: L("divLbl"), openTransientOverlayCount: L("ovMenu"), deadZoneMenuRowCount: L("deadRow"),
brokenMediaCount: L("media"), fixedOverlayOcclusionCount: L("occl"), failedFontCount: L("fonts"),
surfaceRadii: b.radii, nativeSelects: ns, clipped: s20(b.clip), offViewport: s20(b.offVp), tinyTargets: s20(b.tiny),
asymmetricInsets: s20(b.asym), offCenterHeaders: b.offHdr, orphanedSignOutHeaders: b.orphOut, unhighlightedTabGroups: b.unhiTab,
wrappedSegmentedControls: b.wrapSeg, iosZoomInputs: b.iosZoom, unadaptedWideTables: b.wideTbl, rawListTextareas: b.rawTa, enumLeaks: b.enums,
unexplainedKpiCards: b.kpi, squeezedWorkspaces: b.sqz, desktopMobilePromptLeaks: b.pwa, orphanedButtonRows: b.orphBtn,
oversizedFormControls: s25(b.ovCtrl), oversizedActionButtons: s20(b.ovBtn), divorcedLabelHints: s25(b.divLbl),
openTransientOverlays: b.ovMenu.slice(0, 15), deadZoneMenuRows: s20(b.deadRow), brokenMedia: s20(b.media),
fixedOverlayOcclusions: s20(b.occl), failedFonts: b.fonts,
};
}
static _scan(vw, isMobile, minTgt, maxInset, b) {
const enumRe = /^[a-d]\s*[-:]\s+[A-Za-z]/, rawHintRe = /\b(?:one\s+per\s+line|per\s+line|targets?|hosts?|domains?|cidrs?|ips?|allowlist|whitelist)\b/i;
const surfSel = `${MODAL_SEL}, .popover, .toast, .notification, .card, .dropdown`;
for (const el of qd("*")) {
if (!isEl(el)) continue;
const tag = tagOf(el), ds = dat(el);
if (tag === "img" && !ds.brokenMediaAllowed && el.complete && el.naturalWidth === 0) { const rs = ga(el, "src"), ss = ga(el, "srcset"); if (((rs && rs.trim()) || (ss && ss.trim()) || (rs === null && el.currentSrc)) && attr(el, "width") !== "0" && attr(el, "height") !== "0" && !cl(el, `[hidden], ${HID_SEL}, template`) && !A._hid(el) && (!par(el) || vis(par(el)))) b.media.push(ed(el, { src: (el.currentSrc || rs || "").slice(0, 80) })); }
if (!vis(el)) continue;
const st = gcs(el), r = rc(el), it = attr(el, "type"), srcTxt = attr(el, "src").trim();
if (tag === "video" && !ds.brokenMediaAllowed && (el.error || (!el.srcObject && ((el.networkState === 3 && (srcTxt || qs(el, "source[src]"))) || (el.readyState >= 1 && el.videoWidth === 0 && (el.currentSrc || srcTxt)))))) b.media.push(ed(el, { errorCode: el.error ? el.error.code : el.networkState }));
A._auditElementClipping(el, tag, st, r, vw, isMobile, b.clip);
if ((r.right > vw + 1 || r.left < -1) && !A._hScrAnc(el, vw)) b.offVp.push(ed(el, { left: r1(r.left), right: r1(r.right), viewportWidth: vw }));
const wrapLbl = tag === "input" && (it === "checkbox" || it === "radio") ? cl(el, "label") : null, lr = wrapLbl ? rc(wrapLbl) : null;
if (!(tag === "a" && st.display === "inline") && !(lr && lr.width >= minTgt && lr.height >= minTgt) && !el.disabled && mt(el, `${ACT_SEL}, [role='option'], [role='switch']`) && (r.width < minTgt || r.height < minTgt)) b.tiny.push(ed(el, { width: r1(r.width), height: r1(r.height) }));
const fs = num(st.fontSize) || 16;
if (isMobile && (tag === "input" || tag === "textarea") && it !== "hidden" && fs < 16) b.iosZoom.push(ed(el, { fontSizePx: fs }));
if (isMobile && tag === "table") { const cols = qsa(el, "thead th").length; if (cols >= 4 && el.scrollWidth > vw * 1.12) b.wideTbl.push(ed(el, { columns: cols, scrollWidth: rnd(el.scrollWidth), viewportWidth: vw })); }
if (mt(el, surfSel) || /^(?:listbox|menu|tooltip|alert)$/.test(attr(el, "role"))) { const rad = st.borderRadius || "0px"; if (!b.radii[rad]) b.radii[rad] = []; if (b.radii[rad].length < 8) b.radii[rad].push(desc(el)); }
if (tag === "textarea" && !ds.rawTextareaAllowed) { const meta = `${el.id} ${el.name} ${el.placeholder} ${attr(el, "aria-label")}`, val = (el.value || "").trim(); if (rawHintRe.test(meta) || (/^\S+\.\S+\n\S+/m.test(val) && !/\s/.test(val.split("\n")[0]))) b.rawTa.push(ed(el, { meta: meta.trim().slice(0, 80) })); }
if (!el.children.length) { const t = rawTxt(el); if (t.length > 3 && t.length < 40 && enumRe.test(t)) b.enums.push(ed(el, { text: t })); }
const fc = el.firstElementChild;
if (mt(el, "button, [role='button']") && el.children.length === 1 && tagOf(fc) === "svg") { const cr = rc(fc); if (cr.width > 0 && cr.height > 0) { const tg = cr.top - r.top, bg = r.bottom - cr.bottom, lg = cr.left - r.left, rg = r.right - cr.right; if (abs(tg - bg) > maxInset || abs(lg - rg) > maxInset) b.asym.push(ed(el, { insets: { top: r1(tg), bottom: r1(bg), left: r1(lg), right: r1(rg) } })); } }
}
}
static _auditElementClipping(el, tag, st, r, vw, isMobile, clipOut) {
const ds = dat(el), cw = el.clientWidth, sw = el.scrollWidth, ch = el.clientHeight, sh = el.scrollHeight;
const push = (reason, o) => clipOut.push({ element: desc(el), reason, ...o });
const cwh = () => ({ clientWidth: rnd(cw), scrollWidth: rnd(sw) }), chh = () => ({ clientHeight: rnd(ch), scrollHeight: rnd(sh) });
const srOnly = (r.width <= 4 && r.height <= 4) || st.clip === "rect(0px, 0px, 0px, 0px)" || st.clipPath === "inset(50%)";
const ox = oxOf(st), oy = oyOf(st), ell = st.textOverflow === "ellipsis";
const noEll = mt(el, "button, [role='tab'], [class*='kpi-val']") || (cl(el, KPI_SEL) && ((num(st.fontSize) || 14) >= 18 || mt(el, "strong, b, h2, h3, [class*='value']")));
if (!srOnly && isClip(ox) && !ds.ellipsisAllowed && cw > 0 && (!ell || noEll) && sw > cw + (ell ? 3 : 2)) push(ell ? "ellipsis-truncated-control" : "horizontal-text-clipped", { text: txtOf(el).slice(0, 80), ...cwh() });
if (!srOnly && !ds.horizontalScrollAllowed && cw > 0 && r.height <= 120 && !mt(el, CODE_TBL) && !cl(el, CODE_TBL)) {
const deskAuto = !isMobile && vw >= 1024 && isScr(ox), noSb = low(st.scrollbarWidth) === "none";
if (isClip(ox) || (deskAuto && noSb)) {
const isArr = (n) => hasA(n, "data-scroll-arrow") || hasA(n, "data-scroll-affordance") || /scroll-(?:btn|arrow)|strip-arrow/i.test(clsOf(n)) || /scroll/i.test(attr(n, "aria-label"));
const actKids = qv(el, ACT_SEL).filter((c) => {
if (cl(c, MENU_SEL) || isArr(c) || (ell && tagOf(c) === "a" && gcs(c).display === "inline")) return false;
const cp = gcs(c).position;
if (cp === "fixed" || (cp === "absolute" && st.position === "static")) return false;
for (let p = par(c); p && p !== el; p = par(p)) if (isScr(oxOf(gcs(p)))) return false;
return true;
});
if (actKids.length >= 2) {
const maskOf = (n) => { if (!isEl(n)) return false; const ms = gcs(n); return !/^(?:none\s*)*$/i.test(`${ms.maskImage || ""} ${ms.webkitMaskImage || ""}`.trim()); };
const pEl = par(el), inSc = pEl && !mt(pEl, "body, html, main") && rc(pEl).height <= 180;
const hasMask = maskOf(el) || (inSc && maskOf(pEl));
const hasArrow = qv(inSc ? pEl : el, "*").some((a) => {
if (abs(rc(a).top - r.top) > 80) return false;
if (isArr(a)) return true;
if (!/chevron(?!-(?:down|up)\b)/i.test(clsOf(a))) return false;
const cb = cl(a, "button, [role='button']");
return !!(cb && (!el.contains(cb) || (rc(cb).width <= 56 && !/[A-Za-z\u0400-\u04FF]{2,}/.test(txtOf(cb)))));
});
if (!hasMask && !hasArrow) {
if (deskAuto && sw > cw + 4) push("desktop-unindicated-horizontal-scroll-strip", cwh());
for (const c of actKids) {
const cr = rc(c);
if ((cr.left < r.right - 3 && cr.right > r.right + 2) || (cr.left < r.left - 2 && cr.right > r.left + 3)) { push("control-sliced-by-horizontal-strip", { child: desc(c) }); break; }
}
}
}
}
}
if (tag === "button" && !ds.nativeAppearanceAllowed) {
const app = low(st.appearance || st.webkitAppearance);
if (app && app !== "none" && low(st.webkitAppearance) !== "none") {
const kids = [...el.children].filter(vis), tops = kids.map((c) => rc(c).top), span = tops.length >= 2 ? max(...tops) - min(...tops) : 0;
const lh = num(st.lineHeight) || (num(st.fontSize) || 14) * 1.35, vPad = num(st.paddingTop) + num(st.paddingBottom);
if ((kids.length >= 2 && (span >= 12 || ((st.display || "").includes("flex") && (st.flexDirection || "").startsWith("column") && r.height >= 52))) || (r.height >= 64 && (span >= 18 || r.height > lh * 2.3 + vPad))) push("webkit-multiline-button-missing-appearance-none", { heightPx: rnd(r.height) });
}
}
const isModal = mt(el, MODAL_SEL) || (cl(el, MODAL_SEL) && /(?:modal|drawer|sheet)-body/.test(`${el.id} ${clsOf(el)}`));
if (isModal && isClip(oy)) {
const sub = qv(el, "*"), over = (ch > 0 && sh > ch + 6) || sub.some((d) => rc(d).bottom > r.bottom + 6);
if (over && !sub.some((d) => isScr(oyOf(gcs(d))) && d.clientHeight >= 96 && d.scrollHeight > d.clientHeight + 4)) push("unscrollable-modal-scroll-trap", chh());
} else if (!srOnly && isClip(oy) && !ds.verticalClipAllowed && !isRoot(el) && !SKIP_VCLIP.has(tag)) {
const okClamp = num(st.webkitLineClamp) >= 1 && !/^(?:button|input|select|article|section)$/.test(tag) && !/^(?:button|tab|option)$/.test(attr(el, "role")) && !mt(el, ".card") && !qs(el, `${BTN_SEL}, input`);
if (!okClamp) {
if (ch > 0 && sh > ch + 3) push("vertical-text-clipped", { ...chh(), text: txtOf(el).slice(0, 70) });
for (const k of el.children) {
if (!vis(k) || isFlt(gcs(k).position)) continue;
const cr = rc(k);
if (cr.bottom > r.bottom + 2 || cr.top < r.top - 2) { push("child-sliced-by-overflow-hidden", { child: desc(k) }); break; }
}
}
}
if (isScr(oy) && !ds.compactScrollAllowed && tag !== "textarea" && tag !== "select" && sh > 180 && ch > 0 && ch < 88) push("crushed-scroll-container", chh());
}
static _auditInteractionErgonomics(vw, vh, opts, ovOut, dzOut) {
const seenP = new Set(), cands = qsa(DOC, MENU_SEL), mItemSel = "a[href], button, [role='menuitem']";
try { cands.push(...qd("[popover]:popover-open")); } catch (_e) {}
for (const hdr of qd(TOP_BAR)) {
if (!vis(hdr)) continue;
const hr = rc(hdr);
for (const trig of qv(hdr, "[aria-expanded='true']")) {
const cid = attr(trig, "aria-controls").trim(), lnk = cid ? DOC.getElementById(cid) : null, nx = trig.nextElementSibling;
if (isEl(lnk)) cands.push(lnk); else if (isEl(nx)) cands.push(nx);
}
if (hr.height <= 110) {
for (const box of qv(hdr, "div, ul, section")) {
const bs = gcs(box), br = rc(box);
if (!isFlt(bs.position) || br.bottom <= hr.bottom + 24 || br.width < 100 || br.width > 400) continue;
const tops = qv(box, mItemSel).map((a) => rc(a).top);
if (tops.length >= 3 && max(...tops) - min(...tops) >= 44) cands.push(box);
}
}
}
if (!opts.allowOpenMenu) {
for (const p of cands) {
if (!vis(p) || seenP.has(p) || dat(p).persistentMenuAllowed || mt(p, MODAL_SEL) || cl(p, `${MODAL_SEL}, ${HID_SEL}`)) continue;
const ps = gcs(p), pr = rc(p);
if (ps.pointerEvents === "none" || pr.right <= 4 || pr.left >= vw - 4 || pr.bottom <= 4 || pr.top >= vh - 4 || opOf(p) < 0.12) continue;
let pop = false;
try { pop = mt(p, ":popover-open"); } catch (_e) {}
const flt = isFlt(ps.position) || pop;
if (!flt) {
if (cl(p, "aside, [class*='sidebar'], [class*='sidenav'], [class*='side-nav'], [class*='docs-nav'], [role='tree']")) continue;
const navEl = cl(p, "nav");
if (navEl && !cl(navEl, "header, .topbar, .navbar") && vw >= 768 && rc(navEl).width <= 380 && rc(navEl).height >= vh * 0.45) continue;
}
if ((flt || mt(p, MENU_ROOT)) && pr.width >= 96 && pr.width <= vw * 0.88 && pr.height >= 44) { seenP.add(p); ovOut.push(ed(p, { widthPx: rnd(pr.width), heightPx: rnd(pr.height), reason: "open-transient-menu" })); }
}
const locked = !!([bdy(), dEl()].some((x) => x?.classList?.contains("modal-open")) || bdy()?.dataset?.scrollLocked === "true");
if (locked && !qsa(DOC, MODAL_SEL).some(vis)) ovOut.push({ element: "body", reason: "orphaned-scroll-lock" });
}
const seenR = new Set();
for (const root of qd(`${MENU_ROOT}, header details[open], nav details[open]`)) {
if (!vis(root)) continue;
for (const row of qv(root, "li, [role='presentation'], .menu-item, .dropdown-item")) {
if (seenR.has(row) || mt(row, "a, button, [onclick], [hx-get], [hx-post]") || /^(?:menuitem|option|tab|treeitem)$/.test(attr(row, "role")) || dat(row).deadZoneAllowed || qs(row, FRM_EL) || (row.tabIndex >= 0 && gcs(row).cursor === "pointer")) continue;
const rr = rc(row);
if (rr.width < 110 || rr.height < 28 || rr.height > 72) continue;
const ctrls = qv(row, mItemSel);
if (ctrls.length !== 1) continue;
const rt = txtOf(row), ct = txtOf(ctrls[0]), cr = rc(ctrls[0]);
if (rt && rt.length <= ct.length + 2 && (cr.width < rr.width * 0.65 || cr.height < rr.height * 0.58)) { seenR.add(row); dzOut.push({ row: desc(row), target: desc(ctrls[0]), rowWidthPx: rnd(rr.width), targetWidthPx: rnd(cr.width) }); }
}
}
}
static _vRect(el, vw, vh) {
const de = dEl(), r = rc(el), maxR = min(vw, de.clientWidth || vw), maxB = min(vh, de.clientHeight || vh);
let l = max(0, r.left), t = max(0, r.top), rt = min(maxR, r.right), bt = min(maxB, r.bottom);
for (let cur = el; !isRoot(cur); cur = par(cur)) {
if (gcs(cur).position === "fixed") break;
const p = par(cur);
if (isRoot(p)) break;
const ps = gcs(p), ox = oxOf(ps, "visible"), oy = oyOf(ps, "visible"), pr = ox !== "visible" || oy !== "visible" ? rc(p) : null;
if (pr && ox !== "visible") { l = max(l, pr.left); rt = min(rt, pr.right); }
if (pr && oy !== "visible") { t = max(t, pr.top); bt = min(bt, pr.bottom); }
if (rt <= l || bt <= t) return null;
}
return rt > l && bt > t ? { left: l, top: t, right: rt, bottom: bt, width: rt - l, height: bt - t } : null;
}
static _auditOverlayOcclusion(vw, vh, out) {
const overlays = [], modalSel = "dialog[open], [aria-modal='true'], .drawer, [data-drawer], .bottom-sheet";
const isBar = (box, cr, pos) => cr.width >= vw * 0.85 || (cr.height <= 180 && cr.width >= min(vw * 0.72, max(280, ((par(box) ? rc(par(box)).width : 0) || vw) * 0.85)) && (pos === "sticky" || mt(box, `${TOP_BAR}, [role='navigation'], [role='tablist']`)));
const skipOv = (n, cs, cr) => (cs.pointerEvents !== "none" && cr.width >= vw * 0.85 && cr.height >= vh * 0.85) || mt(n, modalSel) || dat(n).overlayOcclusionAllowed || mt(n, MENU_SEL) || cl(n, MENU_SEL);
for (const el of qd("*")) {
if (!vis(el)) continue;
const s = gcs(el), r = rc(el);
if ((s.position !== "fixed" && s.position !== "sticky") || skipOv(el, s, r)) continue;
if (s.pointerEvents !== "none") {
if (r.width >= 24 && r.height >= 20) overlays.push({ root: el, box: el, rect: r, isBar: isBar(el, r, s.position) });
} else {
for (const ch of qv(el, "*")) {
const cs = gcs(ch), ps = par(ch) ? gcs(par(ch)) : null, cr = rc(ch);
if (!skipOv(ch, cs, cr) && cs.pointerEvents !== "none" && (!ps || ps.pointerEvents === "none") && cr.width >= 24 && cr.height >= 20) overlays.push({ root: el, box: ch, rect: cr, isBar: isBar(ch, cr, cs.position) });
}
}
}
if (!overlays.length) return;
const ctrlSel = `${ACT_SEL}, select, textarea, [role='switch']`, seen = new Set(), docScroll = (dEl().scrollHeight || 0) > vh + 4;
for (const tgt of qd(`${ctrlSel}, img, [class*='avatar'], [data-avatar]`)) {
if (!vis(tgt) || seen.has(tgt) || dat(tgt).overlayOcclusionAllowed || cl(tgt, HID_SEL)) continue;
const tag = tagOf(tgt), tr = rc(tgt), isCtrl = mt(tgt, ctrlSel);
if ((tag === "img" && (tr.width < 24 || tr.height < 24 || tr.width > 220 || tr.height > 220)) || (tag === "a" && tr.width > 360 && tr.height > 180)) continue;
if (!isCtrl && tag !== "img" && (tr.width < 24 || tr.height < 24 || tr.width > 160 || tr.height > 160 || qs(tgt, `img, ${BTN_SEL}, ${FRM_EL}`))) continue;
const vr = A._vRect(tgt, vw, vh);
if (!vr) continue;
let scrollAnc = false, scrolledAnc = false;
for (let p = par(tgt); !isRoot(p); p = par(p)) {
if (isScr(gcs(p).overflowY) && p.scrollHeight > p.clientHeight + 4) { scrollAnc = true; if (p.scrollTop > 4) scrolledAnc = true; }
}
const scrolled = (W.scrollY || 0) > 4 || scrolledAnc, feed = docScroll || scrollAnc;
for (const ov of overlays) {
if (ov.root.contains(tgt) || tgt.contains(ov.root)) continue;
if (ov.isBar && !((!scrolled && ov.rect.top <= 96 && ov.rect.bottom <= 220) || (!feed && ov.rect.bottom >= vh - 24 && ov.rect.top >= vh - 160))) continue;
const ix0 = max(ov.rect.left, vr.left), iy0 = max(ov.rect.top, vr.top), ix1 = min(ov.rect.right, vr.right), iy1 = min(ov.rect.bottom, vr.bottom), iw = ix1 - ix0, ih = iy1 - iy0;
if (iw < 6 || ih < 6 || iw * ih < min(180, vr.width * vr.height * 0.15)) continue;
const hit = DOC.elementFromPoint ? DOC.elementFromPoint((ix0 + ix1) / 2, (iy0 + iy1) / 2) : ov.box;
if (hit && (ov.box.contains(hit) || ov.root.contains(hit)) && !tgt.contains(hit)) { seen.add(tgt); out.push(occ(ov.box, tgt, `${rnd(iw)}x${rnd(ih)}`)); break; }
}
}
}
static _auditSearchPopovers(vw, vh, out) {
const empClsRe = /(?:^|[\s_-])empty[-_ ]?(?:state|view|panel|card|box|results?|search|placeholder|message|msg|distant)(?:$|[\s_-])/i;
const isEmp = (e) => hasA(e, "data-empty") || hasA(e, "data-empty-state") || clsOf(e).trim().split(/\s+/).some((t) => /^(?:is-)?empty$/i.test(t)) || empClsRe.test(`${e.id} ${clsOf(e)}`);
const empRe = /\b(?:nothing\s+matches|no\s+results)\b/i, blk = "div, section, article", trigSel = `${TEXT_IN_SEL}, [role='combobox'], [aria-haspopup='listbox'], button[aria-expanded]`;
const isEmpTxt = (x) => mt(x, blk) && rc(x).width >= 180 && rc(x).height >= 72 && rc(x).height <= 420 && empRe.test(txtOf(x));
const bfOf = (s) => `${s.backdropFilter || ""} ${s.webkitBackdropFilter || ""}`;
const bgA = (s) => { const a = A._rgb(s.backgroundColor)[3] / 255; if (a > 0) return a; const bi = s.backgroundImage || ""; return /gradient\(/i.test(bi) && !/transparent|rgba\(\s*\d+[,\s]+\d+[,\s]+\d+[,/\s]+0(?:\.[0-8]\d*)?\s*\)/i.test(bi) ? 1 : 0; };
const unwr = (x) => (mt(x, TEXT_IN_SEL) ? x : qv(x, TEXT_IN_SEL)[0] || x);
let empCands = null;
for (const pop of qd("*")) {
if (!vis(pop) || dat(pop).popoverAlignAllowed) continue;
const ps = gcs(pop), pid = low(pop.id), pcls = clsOf(pop), isLb = attr(pop, "role") === "listbox";
if (!isFlt(ps.position) || ps.pointerEvents === "none" || !(isLb || (pid.includes("search") && /panel|drop|pop|result/.test(pid)) || /search-(?:panel|dropdown|popover)|typeahead|autocomplete/i.test(pcls)) || mt(pop, MODAL_SEL)) continue;
const pr = rc(pop);
if (pr.width < 160 || pr.height < 36 || pr.width > vw - 8 || opOf(pop) < 0.12 || !A._vRect(pop, vw, vh)) continue;
let inp = null;
if (pop.id) {
const ctrl = qv(DOC, "[aria-controls], [aria-owns]").find((n) => !pop.contains(n) && `${attr(n, "aria-controls")} ${attr(n, "aria-owns")}`.split(/\s+/).includes(pop.id));
if (ctrl) inp = unwr(ctrl);
}
for (let h = 0, anc = par(pop); !inp && anc && h < 4; h++, anc = par(anc)) {
let hit = null, bestOv = 23.9;
for (const i of qv(anc, trigSel)) {
if (pop.contains(i) || !(A._isSearchControl(i) || isLb)) continue;
const ir0 = rc(i), ov = hOv(pr, ir0);
if (pr.top >= ir0.bottom - 6 && pr.top <= ir0.bottom + 56 && ov > bestOv) { bestOv = ov; hit = i; }
}
if (hit) inp = unwr(hit);
}
if (!inp || !A._isSearchControl(inp)) continue;
const ir = rc(inp);
let boxEl = inp;
for (let d = 0, cur = par(inp); cur && d < 3; d++, cur = par(cur)) {
const cr = rc(cur);
if (mt(cur, `form, ${HDR_SEL}, main, section`) || cr.height > 68 || /\b(?:toolbar|topbar|bar-row)\b/i.test(clsOf(cur))) break;
if (qv(cur, TEXT_IN_SEL).filter((i) => !pop.contains(i)).length > 1 || qv(cur, BTN_SEL).some((b) => !pop.contains(b) && isActBtn(b))) break;
if ((cur.contains(pop) && cr.width > ir.width + 140) || (boxEl !== inp && rc(boxEl).width < cr.width * 0.75)) break;
if (hasSurf(gcs(cur)) || cr.width <= ir.width + 96) boxEl = cur;
}
const br = rc(boxEl), hasSibBtn = !!(par(pop) && qv(par(pop), BTN_SEL).some((b) => {
if (pop.contains(b) || boxEl.contains(b)) return false;
const sbr = rc(b);
return sbr.width >= 44 && abs(sbr.top - br.top) <= 24 && min(abs(sbr.left - br.right), abs(br.left - sbr.right)) <= 36;
}));
if ((hasSibBtn && (pr.right > br.right + 10 || pr.left < br.left - 10)) || (!cl(inp, HDR_SEL) && (pr.right > br.right + 12 || pr.left < br.left - 12))) out.push(occ(pop, boxEl, `${rnd(pr.width)}>${rnd(br.width)}`, "search-popover-overshoots-input-box"));
let alpha = bgA(ps), bf = bfOf(ps);
for (const ch of pop.children) {
if (!vis(ch)) continue;
const cr = rc(ch), cs = gcs(ch);
if (cr.width >= pr.width - 4 && cr.height >= pr.height - 4) { alpha = max(alpha, bgA(cs)); bf += ` ${bfOf(cs)}`; }
}
const trl = alpha < (/blur\(\s*[1-9]/i.test(bf) ? 0.93 : 0.96);
if (trl) out.push(occ(pop, "backdrop", `${rnd(pr.width)}x${rnd(pr.height)}`, "translucent-search-popover-bleed"));
if (!empCands) empCands = qv(DOC, "*").filter((e) => !cl(e, `${HDR_SEL}, footer, aside`) && (isEmp(e) || (isEmpTxt(e) && !qv(e, blk).some(isEmpTxt))));
for (const emp of empCands) {
if (pop.contains(emp) || emp.contains(pop) || opOf(emp) < 0.3) continue;
for (const t of qsa(emp, "*")) {
const tt = tagOf(t), ts = gcs(t);
if (ts.display === "none" || ts.visibility === "hidden" || opVal(ts) === 0 || A._hid(par(t))) continue;
const er = rc(t);
if (er.width <= 0 || er.height <= 0 || (!trl && er.left >= pr.left + 2 && er.right <= pr.right - 2 && er.top >= pr.top + 2 && er.bottom <= pr.bottom - 2)) continue;
const isTgt = tt === "svg" || tt === "img" || mt(t, BTN_SEL) || /icon|circle|badge|illus/i.test(clsOf(t)) || (t.children.length <= 1 && er.width >= 24 && er.width <= 120 && er.height >= 24 && er.height <= 120 && abs(er.width - er.height) <= 16 && num(ts.borderRadius) >= 12);
if (isTgt && hOv(pr, er) >= 24 && er.bottom > pr.top + 8 && er.top <= pr.bottom + 48) { out.push(occ(pop, t, `${rnd(pr.width)}x${rnd(er.height)}`, "search-popover-unmasked-empty-state")); break; }
}
}
}
}
static _sibColl(out) {
const seen = new Set();
for (const elA of qd("button, [role='option'], [role='listitem'], article, [class*='card'], [class*='item'], [class*='episode'], li")) {
if (!vis(elA) || dat(elA).overlayOcclusionAllowed) continue;
const sA = gcs(elA);
if (isFlt(sA.position) || sA.position === "sticky" || sA.display === "inline" || sA.display === "contents") continue;
const rA = rc(elA);
if (rA.width <= 48 && rA.height <= 48) continue;
const boxA = A._flowBox(elA, sA, rA);
for (let sib = elA.nextElementSibling, n = 0; sib && n < 4; sib = sib.nextElementSibling) {
if (!vis(sib) || dat(sib).overlayOcclusionAllowed) continue;
const sB = gcs(sib);
if (isFlt(sB.position) || sB.position === "sticky" || sB.display === "contents") continue;
n += 1;
const rB = rc(sib);
if (rB.width <= 48 && rB.height <= 48) continue;
const iw = hOv(boxA, rB), ih = min(boxA.bottom, rB.bottom) - max(boxA.top, rB.top), key = `${desc(elA)}@${rnd(rA.top)}>${desc(sib)}@${rnd(rB.top)}`;
if (iw > 4 && ih > 3 && !seen.has(key)) { seen.add(key); out.push(occ(elA, sib, `${rnd(iw)}x${rnd(ih)}`, "sibling-overflow-collision")); }
}
}
}
static _flowBox(el, s, r) {
let left = r.left, top = r.top, right = r.right, bottom = r.bottom;
const vX = (x) => oxOf(x, "visible") === "visible", vY = (x) => oyOf(x, "visible") === "visible", oxVis = vX(s), oyVis = vY(s);
if (!oxVis && !oyVis) return { left, top, right, bottom };
const clean = !qsa(el, "*").some((d) => {
const ds = gcs(d), atomic = !isEl(d) || ATOMIC_BOX.has(tagOf(d));
return isFlt(ds.position) || ds.visibility === "hidden" || opVal(ds) === 0 || (!atomic && (!vX(ds) || !vY(ds)));
});
if (clean && DOC.createRange) {
try {
const rng = DOC.createRange(); rng.selectNodeContents(el);
const rr = rc(rng);
if (rr && rr.width > 0 && rr.height > 0) {
if (oxVis) { left = min(left, rr.left); right = max(right, rr.right); }
if (oyVis) { top = min(top, rr.top); bottom = max(bottom, rr.bottom); }
}
} catch (_e) {}
}
const stack = [...el.children].map((c) => ({ n: c, ox: oxVis, oy: oyVis }));
while (stack.length) {
const { n: ch, ox, oy } = stack.pop();
if (!vis(ch)) continue;
const cs = gcs(ch);
if (isFlt(cs.position) || mt(ch, MENU_SEL)) continue;
const cr = rc(ch);
if (ox) { left = min(left, cr.left); right = max(right, cr.right); }
if (oy) { top = min(top, cr.top); bottom = max(bottom, cr.bottom); }
const cOx = ox && vX(cs), cOy = oy && vY(cs);
if (cOx || cOy) for (const k of ch.children) stack.push({ n: k, ox: cOx, oy: cOy });
}
return { left, top, right, bottom };
}
static _auditDesktopProportions(vw, isMobile, out) {
if (isMobile || vw < 1024) return;
const anchors = qv(DOC, "main > *, section, [class*='hero'], [class*='profile'], [class*='summary']").filter((el) => { const r = rc(el); return !cl(el, `${HDR_SEL}, footer, ${MODAL_SEL}`) && r.height >= 44 && r.height <= 640 && r.width >= 880 && r.width < vw * 0.96; });
for (const p of qd("section, article, .panel, [class*='composer'], [class*='workspace'], [class*='editor']")) {
if (!vis(p) || cl(p, `form, ${MODAL_SEL}, .popover, ${HDR_SEL}, aside, footer`)) continue;
const pr = rc(p);
if (pr.width <= 200 || pr.width > 520 || pr.height < 220) continue;
const grid2 = qsa(p, "div, section, fieldset").slice(0, 80).some((n) => isEl(n) && gcs(n).display === "grid" && (gcs(n).gridTemplateColumns || "").trim().split(/\s+/).length >= 2);
const mEl = cl(p, "main"), mr = mEl ? rc(mEl) : null;
if (!grid2 && qs(p, "form") && pr.width >= 440 && (abs(pr.left - (vw - pr.right)) <= 72 || (mr && abs((pr.left - mr.left) - (mr.right - pr.right)) <= 72))) continue;
const sibW = anchors.reduce((mx, a) => (a === p || a.contains(p) || p.contains(a) ? mx : max(mx, rc(a).width)), 0);
if (sibW < 880 || pr.width / sibW >= 0.62) continue;
const ctrls = qv(p, `input${NOT_HID}, textarea, select, button, [role='switch'], [role='combobox']`);
if (grid2 || ctrls.some((c) => tagOf(c) === "textarea") || ctrls.length >= 5) out.push(ed(p, { panelWidthPx: rnd(pr.width), surroundingWidthPx: rnd(sibW), viewportWidth: vw, controls: ctrls.length }));
}
}
static _pwa(vw, isMobile, out) {
if (isMobile || vw < 1024 || W.matchMedia?.("(pointer: coarse)").matches) return;
const re = /\b(?:add\s+to\s+(?:your\s+)?home\s+screen|for\s+full[- ]?screen\s+one[- ]?tap\s+access)\b|\u043d\u0430\s+\u044d\u043a\u0440\u0430\u043d\s+\u0434\u043e\u043c\u043e\u0439/i;
for (const el of qd("button, a, [role='button'], [data-pwa-install], [data-pwa-install-wrap], div, section, aside")) {
if (!vis(el)) continue;
const r = rc(el), txt = txtOf(el);
if (r.width <= 960 && r.height <= 220 && txt && txt.length <= 220 && (re.test(txt) || /^install\s+(?:the\s+)?app$/i.test(txt) || (mt(el, "[data-pwa-install], [data-pwa-install-wrap]") && /install|home\s*screen/i.test(txt))) && !cl(par(el), "[data-pwa-install-wrap]")) out.push(ed(el, { text: txt.slice(0, 120) }));
}
}
static _auditFormActionBalance(out) {
const seen = new Set();
for (const form of qd("form")) {
if (!vis(form) || cl(form, `${MODAL_SEL}, ${HDR_SEL}, aside, footer, table`)) continue;
const inputs = qv(form, TEXT_IN_SEL);
if (!inputs.length) continue;
const maxInW = max(...inputs.map((i) => rc(i).width));
if (maxInW < 320) continue;
const cands = qsa(form, "div, footer"), fr = rc(form);
if (isEl(form.nextElementSibling)) cands.push(form.nextElementSibling);
for (const row of cands) {
if (!vis(row) || seen.has(row) || (cl(row, "form") && cl(row, "form") !== form)) continue;
const rr = rc(row);
if (rr.width < 320 || rr.width > 580 || rr.height > 96) continue;
const btns = qv(row, BTN_SEL).filter((b) => par(b) === row);
if (btns.length < 1 || btns.length > 2 || [...row.children].some((ch) => vis(ch) && !btns.includes(ch)) || txtOf(row).length > btns.map(txtOf).join(" ").length + 4) continue;
const minL = min(...btns.map((b) => rc(b).left)), maxR = max(...btns.map((b) => rc(b).right)), minW = btns.length >= 2 ? 64 : 80;
if ((abs(rr.right - maxR) <= 24 || abs(fr.right - maxR) <= 48) && btns.every((b) => { const bw = rc(b).width; return bw >= minW && bw <= 240; })) continue;
if (minL - rr.left > rr.width * 0.44 && btns.reduce((s, b) => s + rc(b).width, 0) < maxInW * 0.68) { seen.add(row); out.push({ row: desc(row), leftGapPx: rnd(minL - rr.left), rowWidthPx: rnd(rr.width) }); }
}
}
}
static _auditFormControlPsychology(vw, isMobile, cOut, bOut, lOut) {
if (isMobile || vw < 768) return;
const tokRe = (p) => new RegExp(`(?:^|[\\s._-])(?:${p})(?:$|[\\s._-])`, "i");
const sNumRe = tokRe("height|weight|age|zip|postal|cvv|cvc|otp|pin|price|rate|amount|fee|qty|quantity|port"), dyRe = tokRe("birth_?day|dob_?day|day|birth_?year|dob_?year|year"), moRe = tokRe("birth_?month|dob_?month|month");
const pushC = (n, w, mx, rsn) => cOut.push(ed(n, rsn ? { widthPx: rnd(w), maxPx: mx, reason: rsn } : { widthPx: rnd(w), maxPx: mx }));
if (vw >= 1024) {
const fcSel = `${TEXT_IN_SEL}, select, [role='combobox'], [aria-haspopup='listbox']`;
const isFC = (n) => vis(n) && !/^(?:range|file|submit|button|reset)$/.test(low(attr(n, "type")));
for (const el of qd(fcSel)) {
if (!isFC(el) || dat(el).wideInputAllowed) continue;
const r = rc(el);
if (A._isSearchControl(el)) {
let sh = null;
for (let d = 0, p = par(el); p && d < 2; d++, p = par(p)) {
const pr = rc(p), pCls = clsOf(p);
if (mt(p, `form, ${HDR_SEL}, main, section`) || pr.height > 68 || /\b(?:toolbar|topbar|bar-row|header)\b/i.test(pCls) || qv(p, TEXT_IN_SEL).length !== 1) break;
if (qv(p, `h1, h2, h3, h4, select, [role='tablist'], [role='combobox'], [aria-haspopup], ${TOG_SEL}`).some((c) => c !== el)) break;
const pBtns = qv(p, BTN_SEL);
if (pBtns.length >= 2 || pBtns.some(isActBtn) || txtOf(p).length > 12) break;
if ((sh && rc(sh).width < pr.width * 0.75) || (hasSurf(gcs(el)) && r.width < pr.width * 0.65 && !/\b(?:search|input|field)[-_ ]?(?:box|shell|tube|pill|field|input|wrap)\b/i.test(pCls))) break;
if (hasSurf(gcs(p))) sh = p;
}
const sw = sh ? rc(sh).width : 0, effW = max(r.width, sw);
if (effW > 780) pushC(sh && sw > r.width ? sh : el, effW, 780, "oversized-search-input");
continue;
}
if (cl(el, HDR_SEL)) continue;
if (r.width > 660) { pushC(el, r.width, 660); continue; }
const mEl = cl(el, MODAL_SEL);
if (mEl && rc(mEl).width <= 480 && qsa(mEl, fcSel).filter(isFC).length <= 2) continue;
const meta = A._meta(el), it = low(attr(el, "type")), im = low(attr(el, "inputmode")), ml = +attr(el, "maxlength") || 0;
const isNum = it === "number" || im === "numeric" || im === "decimal" || (ml > 0 && ml <= 8) || sNumRe.test(meta);
if (dyRe.test(meta) && r.width > 240) pushC(el, r.width, 240);
else if (moRe.test(meta) && r.width > 300) pushC(el, r.width, 300);
else if (isNum && r.width > 330) pushC(el, r.width, 330);
}
for (const b of qd(`${BTN_SEL}, input[type='submit'], input[type='button']`)) {
const bt = tagOf(b);
if (!vis(b) || (bt === "a" && !/btn|button/i.test(clsOf(b)) && attr(b, "role") !== "button") || dat(b).wideButtonAllowed || cl(b, `${MODAL_SEL}, .popover, ${HDR_SEL}, aside, table`)) continue;
if (hasA(b, "aria-expanded") || hasA(b, "aria-haspopup") || qs(b, "input[type='file']") || /^(?:tab|menuitem|option|switch|combobox)$/.test(attr(b, "role"))) continue;
const br = rc(b);
if (br.width <= 420 || br.height < 34 || br.height > 68) continue;
const txt = b.value ? String(b.value).trim() : txtOf(b);
if (bt !== "button" && bt !== "input" && /\b(?:drop|upload|search|cmd\s*\+\s*k|\u2318k)\b/i.test(`${clsOf(b)} ${txt}`)) continue;
if (txt.length > 0 && txt.length <= 48) bOut.push(ed(b, { widthPx: rnd(br.width), text: txt }));
}
}
A._auditDivorcedLabelHints(lOut);
}
static _auditDivorcedLabelHints(lOut) {
const seen = new Set(), hSel = "small, span, em";
const okH = (n, t) => t && !/^\d+\s*(?:\/|of)\s*\d+$/i.test(t) && !/count|limit/i.test(clsOf(n));
for (const lbl of qd("label, [class*='form-label'], [class*='field-label'], [class*='input-label']")) {
if (!vis(lbl) || cl(lbl, "[role='radiogroup']") || qs(lbl, `${FRM_EL}, button, [role='switch'], [role='combobox']`)) continue;
const fid = ga(lbl, "for"), fel = fid ? DOC.getElementById(fid) : null, p = par(lbl);
if ((fel && mt(fel, TOG_SEL)) || (p && rc(p).height <= 56 && qs(p, TOG_SEL))) continue;
const lr = rc(lbl), hint = qv(lbl, hSel).filter((c) => par(c) === lbl && !qs(c, "a, button")).pop();
if (hint && lr.width >= 260 && lr.height <= 44 && !seen.has(lbl)) {
const ht = rawTxt(hint), hr = rc(hint);
if (okH(hint, ht) && hr.right >= lr.right - 24) {
const ft = txtOf(lbl), tr = A._prefR(lbl, hint, lr, ft, ht);
if (hr.left - tr > 180) { seen.add(lbl); lOut.push(ed(lbl, { gapPx: rnd(hr.left - tr), text: ft.slice(0, 80) })); }
}
continue;
}
if (!p || seen.has(p) || p.children.length !== 2 || p.children[0] !== lbl) continue;
const sib = p.children[1];
if (!vis(sib) || !mt(sib, hSel) || qs(sib, "a, button")) continue;
const pr = rc(p), hr = rc(sib), st = rawTxt(sib);
if (pr.width >= 260 && pr.height <= 44 && abs(hr.top - lr.top) <= 14 && hr.right >= pr.right - 24 && okH(sib, st) && hr.left - lr.right > 180) { seen.add(p); lOut.push(ed(p, { gapPx: rnd(hr.left - lr.right), text: txtOf(p).slice(0, 80) })); }
}
}
static _prefR(lbl, hintEl, lr, fullTxt, hintTxt) {
try {
const range = DOC.createRange(); range.setStart(lbl, 0); range.setEndBefore(hintEl);
const tr = rc(range); if (tr.width > 0) return tr.right;
} catch (_e) {}
return lr.left + max(1, fullTxt.length - hintTxt.length) * ((num(gcs(lbl).fontSize) || 14) * 0.62);
}
static _isSearchControl(el) {
if (low(attr(el, "type")) === "search" || attr(el, "role") === "searchbox" || ["q", "query", "search", "filter", "keywords"].includes(low(attr(el, "name")))) return true;
if (SEARCH_HINT_RE.test(`${el.id} ${clsOf(el)} ${attr(el, "placeholder")} ${attr(el, "aria-label")}`.trim())) return true;
if (!mt(el, TEXT_IN_SEL) || el.readOnly || attr(el, "role") === "combobox") return false;
if (cl(el, "[role='search']")) return true;
for (let d = 0, cur = par(el); cur && d < 3; d++, cur = par(cur)) if (/\bsearch(?:[-_ ]?(?:bar|box|input|field|wrap))?\b/i.test(clsOf(cur)) && rc(cur).height <= 80) return true;
return false;
}
static _meta(el) {
const sh = par(el) ? qs(par(el), "input[type='hidden']") : null;
const sm = sh ? `${attr(sh, "name")} ${sh.id || ""}` : "", al = attr(el, "aria-label");
const lbid = attr(el, "aria-labelledby").trim().split(/\s+/)[0], lbel = lbid ? DOC.getElementById(lbid) : null;
let lt = lbel ? rawTxt(lbel) : "";
if (!lt && el.id) { const fl = qsa(DOC, "label[for]").find((l) => ga(l, "for") === el.id); if (fl) lt = rawTxt(fl); }
const pv = el.previousElementSibling;
if (!lt && par(el) && mt(pv, "label, [class*='label']")) lt = rawTxt(pv);
return `${attr(el, "name")} ${el.id || ""} ${sm} ${SHORT_LBL_RE.test(al.trim()) ? al : ""} ${SHORT_LBL_RE.test(lt) ? lt.replace(/\([^)]*\)|\*/g, " ") : ""}`.replace(/([a-z0-9])([A-Z])/g, "$1_$2");
}
static _auditFonts(failedOut) {
let loaded = 0;
if (DOC.fonts?.forEach) DOC.fonts.forEach((f) => { if (f.status === "loaded") loaded += 1; else if (f.status === "error") failedOut.push({ family: f.family, status: f.status }); });
const h1 = qs(DOC, "h1"), hs = h1 ? gcs(h1) : null, bs = bdy() ? gcs(bdy()) : { fontFamily: "", fontSize: "" };
return { bodyFont: bs.fontFamily, bodySize: bs.fontSize, h1Font: hs ? hs.fontFamily : null, h1Size: hs ? hs.fontSize : null, loadedFaces: loaded };
}
static _hdrSym(out, orphOut, maxDrift) {
const signOutRe = /^(?:sign\s*out|log\s*out|\u0432\u044b\u0439\u0442\u0438|\u05d4\u05ea\u05e0\u05ea\u05e7)$/i;
for (const hdr of qd("header, [role='banner'], .topbar, .app-header, .navbar")) {
if (!vis(hdr)) continue;
const so = qv(hdr, "button, a").find((c) => signOutRe.test(rawTxt(c)));
if (so && !qs(hdr, "[data-user-identity], .avatar, .user-chip, .user-name, .user-menu, .account-menu") && !/@\S+\.\S+/.test(hdr.innerText || "")) {
const sr = rc(so);
const near = qv(hdr, "span, div, button, strong").some((n) => { const t = rawTxt(n); return n !== so && !n.contains(so) && !n.children.length && abs(rc(n).right - sr.left) < 220 && t.length >= 2 && t.length <= 40 && !/paused|sync|utc|online/i.test(t); });
if (!near) orphOut.push({ header: desc(hdr), signOutControl: desc(so) });
}
const kids = [...hdr.children].filter(vis);
if (kids.length !== 3) continue;
const hr = rc(hdr), mr = rc(kids[1]), drift = r1((mr.left + mr.width / 2) - (hr.left + hr.width / 2));
if (abs(drift) > maxDrift && mr.left > hr.left + hr.width * 0.2 && mr.right < hr.right - hr.width * 0.2) out.push({ header: desc(hdr), middleChild: desc(kids[1]), driftPx: drift });
}
}
static _tabs(isMobile, unhiOut, wrapOut) {
for (const grp of qd(TAB_GRP_SEL)) {
if (!vis(grp)) continue;
let items = qv(grp, "button, a, [role='tab']").filter((el) => par(el) === grp);
if (items.length < 2) items = qv(grp, "[role='tab']").filter((el) => cl(el, TAB_GRP_SEL) === grp);
if (items.length < 2) continue;
const isVert = attr(grp, "aria-orientation") === "vertical" || (!isMobile && (gcs(grp).flexDirection || "").startsWith("column"));
const mapI = (fn) => items.map(fn), tops = mapI((el) => rc(el).top);
if (!isVert && max(...tops) - min(...tops) > 8) wrapOut.push({ group: desc(grp), itemCount: items.length });
const rgbs = mapI((el) => A._rgb(gcs(el).backgroundColor)), trgbs = mapI((el) => A._rgb(gcs(el).color));
const wts = mapI((el) => gcs(el).fontWeight || "400"), shd = mapI((el) => gcs(el).boxShadow || "none"), brd = mapI((el) => (gcs(el).borderBottomColor || "") + (gcs(el).borderColor || ""));
let bgD = 0, txD = 0;
for (let i = 1; i < rgbs.length; i++) { bgD = max(bgD, A._rgbD(rgbs[0], rgbs[i])); txD = max(txD, A._rgbD(trgbs[0], trgbs[i])); }
const uq = (a) => new Set(a).size > 1;
if (bgD < 22 && !(txD >= 35 && uq(wts)) && !uq(shd) && !uq(brd)) unhiOut.push({ group: desc(grp), itemCount: items.length, maxBgDelta: rnd(bgD) });
}
}
static _kpi(out) {
const units = new Set(["kb", "mb", "gb", "tb", "pb", "ms", "sec", "min", "hr", "hrs", "am", "pm", "utc"]);
for (const card of qd(KPI_SEL)) {
if (!vis(card) || dat(card).compactKpiAllowed || cl(par(card), KPI_SEL)) continue;
const raw = txtOf(card);
if (!raw || !/\d/.test(raw)) continue;
const words = (raw.match(/[A-Za-z\u0400-\u04FF\u0590-\u05FF]{2,}/g) || []).filter((w) => !units.has(low(w)));
if (words.length < 3) out.push({ card: desc(card), text: raw.slice(0, 80), explanatoryWords: words.length });
}
}
static _rgb(str) {
if (!str || str === "transparent") return [0, 0, 0, 0];
const m = str.match(/rgba?\(\s*(\d+)[,\s]+(\d+)[,\s]+(\d+)(?:[,/\s]+([\d.]+))?/);
if (m) { const a = m[4] != null ? +m[4] : 1; return [+m[1] * a, +m[2] * a, +m[3] * a, a * 255]; }
try {
const c = (A._ctx ||= Object.assign(DOC.createElement("canvas"), { width: 1, height: 1 }).getContext("2d", { willReadFrequently: true }));
if (c) { c.clearRect(0, 0, 1, 1); c.fillStyle = str; c.fillRect(0, 0, 1, 1); const d = c.getImageData(0, 0, 1, 1).data, a = d[3] / 255; return [d[0] * a, d[1] * a, d[2] * a, d[3]]; }
} catch (_e) {}
return [0, 0, 0, 0];
}
static _rgbD(a, b) { return abs(a[0] - b[0]) + abs(a[1] - b[1]) + abs(a[2] - b[2]) + abs(a[3] - b[3]) * 0.5; }
static _hScrAnc(el, vw) {
const legitSel = `${CODE_TBL}, [role='region'], ${TAB_GRP_SEL}, [class*='table'], [class*='carousel'], [class*='pill'], [class*='track'], [class*='tabs'], [data-horizontal-scroll]`;
const wrapSel = "main, body, .app, .shell, .page, section, #app, #root, [class*='app-shell'], [class*='page-shell']";
for (let cur = par(el); !isRoot(cur); cur = par(cur)) {
if (!isScr(oxOf(gcs(cur))) || cur.scrollWidth <= cur.clientWidth + 1) continue;
if (!(mt(cur, legitSel) || [...cur.children].some((c) => isEl(c) && mt(c, CODE_TBL))) && mt(cur, wrapSel) && rc(cur).width > vw * 0.9) continue;
return true;
}
return false;
}
static _hid(el) {
for (let cur = el; isEl(cur); cur = par(cur)) { const s = gcs(cur); if (s.display === "none" || s.visibility === "hidden" || opVal(s) === 0) return true; }
return false;
}
static _vis(el) { const r = rc(el); return r.width > 0 && r.height > 0 && !A._hid(el); }
static _dsc(el) {
const c = clsOf(el).trim(), id = el.id ? `#${el.id}` : "", cls = c ? "." + c.split(/\s+/).slice(0, 2).join(".") : "";
return `${tagOf(el) || "el"}${id}${cls}`;
}
}
A = DomGeometryAuditor;
return A.run();
})();
