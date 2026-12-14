/**
 * RentLoop — Full-Stack Interactive UI/UX Controller
 * Connects to FastAPI REST APIs with JWT auth and XSS-safe rendering.
 */

(function () {
  const TOKEN_KEY = "rentloop_token";

  const state = {
    items: [],
    category: "all",
    duration: "daily", // daily | weekly | monthly
    priceRange: "any", // any | under500 | 500to1500 | above1500
    maxDistanceKm: "any",
    sort: "newest",
    viewMode: "grid", // grid | map
    verifiedOnly: false,
    searchQuery: "",
    location: "Bengaluru, IN",
    userPin: null, // { lat, lng, label }
    wishlist: new Set(),
    user: null,
    activeRentalsTab: "bookings",
  };

  // DOM Elements
  const listingsGrid = document.getElementById("listingsGrid");
  const emptyState = document.getElementById("emptyState");
  const resultsCount = document.getElementById("resultsCount");
  const searchInput = document.getElementById("searchInput");
  const searchClearBtn = document.getElementById("searchClearBtn");
  const searchSubmitBtn = document.getElementById("searchSubmitBtn");
  const verifiedCheckbox = document.getElementById("verifiedOnlyCheckbox");
  const wishlistCountBadge = document.getElementById("wishlistCountBadge");
  const myRentalsBtn = document.getElementById("myRentalsBtn");

  // Auth UI
  const authNavBtn = document.getElementById("authNavBtn");
  const userMenuWrapper = document.getElementById("userMenuWrapper");
  const avatarBtn = document.getElementById("avatarBtn");
  const avatarInitials = document.getElementById("avatarInitials");
  const userMenu = document.getElementById("userMenu");
  const userMenuName = document.getElementById("userMenuName");
  const userMenuEmail = document.getElementById("userMenuEmail");
  const logoutBtn = document.getElementById("logoutBtn");

  // Dropdowns
  const locationBtn = document.getElementById("locationBtn");
  const locationMenu = document.getElementById("locationMenu");
  const selectedLocation = document.getElementById("selectedLocation");

  const priceBtn = document.getElementById("priceBtn");
  const priceMenu = document.getElementById("priceMenu");
  const selectedPriceLabel = document.getElementById("selectedPriceLabel");

  const sortBtn = document.getElementById("sortBtn");
  const sortMenu = document.getElementById("sortMenu");
  const selectedSortLabel = document.getElementById("selectedSortLabel");
  const radiusBtn = document.getElementById("radiusBtn");
  const radiusMenu = document.getElementById("radiusMenu");
  const selectedRadiusLabel = document.getElementById("selectedRadiusLabel");
  const saveSearchBtn = document.getElementById("saveSearchBtn");
  const makeOfferBtn = document.getElementById("makeOfferBtn");
  const viewGridBtn = document.getElementById("viewGridBtn");
  const viewMapBtn = document.getElementById("viewMapBtn");
  const mapViewSection = document.getElementById("mapViewSection");

  const reviewModalBackdrop = document.getElementById("reviewModalBackdrop");
  const closeReviewModal = document.getElementById("closeReviewModal");
  const reviewForm = document.getElementById("reviewForm");
  const reviewModalSubtitle = document.getElementById("reviewModalSubtitle");
  const starPicker = document.getElementById("starPicker");

  const receiptModalBackdrop = document.getElementById("receiptModalBackdrop");
  const closeReceiptModal = document.getElementById("closeReceiptModal");
  const receiptModalTitle = document.getElementById("receiptModalTitle");
  const receiptModalSubtitle = document.getElementById("receiptModalSubtitle");
  const receiptModalBody = document.getElementById("receiptModalBody");

  // Custom Pinpoint Map Pickers
  const openPinLocationBtn = document.getElementById("openPinLocationBtn");
  const pinLocationModalBackdrop = document.getElementById("pinLocationModalBackdrop");
  const closePinLocationModal = document.getElementById("closePinLocationModal");
  const userPinCoords = document.getElementById("userPinCoords");
  const useUserGpsBtn = document.getElementById("useUserGpsBtn");
  const saveUserPinBtn = document.getElementById("saveUserPinBtn");
  const clearUserPinBtn = document.getElementById("clearUserPinBtn");

  const itemPinCoords = document.getElementById("itemPinCoords");
  const useItemGpsBtn = document.getElementById("useItemGpsBtn");

  let leafletMap = null;
  let leafletLoadPromise = null;
  let itemsAbortController = null;
  let mapMarkersLayer = null;
  let itemPickerMap = null;
  let itemPickerMarker = null;
  let itemPinPos = { lat: 12.9716, lng: 77.5946 };
  let userPickerMap = null;
  let userPickerMarker = null;
  let tempUserPinPos = { lat: 12.9716, lng: 77.5946, label: "Pinned Location" };
  let pendingReviewBookingId = null;
  let selectedReviewStars = 5;

  // Restore saved user pin if available
  try {
    const savedPin = JSON.parse(localStorage.getItem("rentloop_user_pin") || "null");
    if (savedPin && Number.isFinite(savedPin.lat) && Number.isFinite(savedPin.lng)) {
      state.userPin = savedPin;
      selectedLocation.textContent = savedPin.label || "Pinned Location";
    }
  } catch {
    // ignore invalid localStorage data
  }

  const notifBtn = document.getElementById("notifBtn");
  const notifMenu = document.getElementById("notifMenu");
  const notifList = document.getElementById("notifList");
  const markReadBtn = document.getElementById("markReadBtn");

  // Profile, Public Owner, Report & Admin Modals
  const openProfileBtn = document.getElementById("openProfileBtn");
  const openAdminBtn = document.getElementById("openAdminBtn");
  const profileModalBackdrop = document.getElementById("profileModalBackdrop");
  const closeProfileModal = document.getElementById("closeProfileModal");
  const profileStatusSubtitle = document.getElementById("profileStatusSubtitle");
  const profileUpdateForm = document.getElementById("profileUpdateForm");
  const kycRequestForm = document.getElementById("kycRequestForm");
  const changePwForm = document.getElementById("changePwForm");
  const logoutAllBtn = document.getElementById("logoutAllBtn");

  const ownerProfileBackdrop = document.getElementById("ownerProfileBackdrop");
  const closeOwnerProfileModal = document.getElementById("closeOwnerProfileModal");
  const ownerProfileTitle = document.getElementById("ownerProfileTitle");
  const ownerProfileMeta = document.getElementById("ownerProfileMeta");
  const ownerProfileBody = document.getElementById("ownerProfileBody");

  const reportModalBackdrop = document.getElementById("reportModalBackdrop");
  const closeReportModal = document.getElementById("closeReportModal");
  const reportForm = document.getElementById("reportForm");

  const adminModalBackdrop = document.getElementById("adminModalBackdrop");
  const closeAdminModal = document.getElementById("closeAdminModal");
  const adminModalBody = document.getElementById("adminModalBody");

  const showResetFlowBtn = document.getElementById("showResetFlowBtn");
  const resetPwForm = document.getElementById("resetPwForm");
  const requestResetTokenBtn = document.getElementById("requestResetTokenBtn");
  const devResetHint = document.getElementById("devResetHint");

  const actionModalBackdrop = document.getElementById("actionModalBackdrop");
  const closeActionModal = document.getElementById("closeActionModal");
  const actionModalTitle = document.getElementById("actionModalTitle");
  const actionModalSubtitle = document.getElementById("actionModalSubtitle");
  const actionModalBody = document.getElementById("actionModalBody");

  const sendEmailVerifyBtn = document.getElementById("sendEmailVerifyBtn");
  const devEmailVerifyHint = document.getElementById("devEmailVerifyHint");
  const emailVerifyForm = document.getElementById("emailVerifyForm");
  const emailVerifyTokenInput = document.getElementById("emailVerifyTokenInput");

  const recentlyViewedSection = document.getElementById("recentlyViewedSection");
  const recentlyViewedGrid = document.getElementById("recentlyViewedGrid");

  let realtimeWs = null;
  let pendingReportTarget = null;
  let activeAdminTab = "kyc";
  let cachedAdminData = null;

  // Modals
  const itemModalBackdrop = document.getElementById("itemModalBackdrop");
  const itemModalBody = document.getElementById("itemModalBody");
  const closeItemModal = document.getElementById("closeItemModal");

  const listModalBackdrop = document.getElementById("listModalBackdrop");
  const listItemBtn = document.getElementById("listItemBtn");
  const closeListModal = document.getElementById("closeListModal");
  const cancelListBtn = document.getElementById("cancelListBtn");
  const listItemForm = document.getElementById("listItemForm");

  const authModalBackdrop = document.getElementById("authModalBackdrop");
  const closeAuthModal = document.getElementById("closeAuthModal");
  const loginForm = document.getElementById("loginForm");
  const registerForm = document.getElementById("registerForm");
  const authErrorMsg = document.getElementById("authErrorMsg");
  const googleSignInBtn = document.getElementById("googleSignInBtn");
  const googleAuthDivider = document.getElementById("googleAuthDivider");

  const myRentalsModalBackdrop = document.getElementById("myRentalsModalBackdrop");
  const closeMyRentalsModal = document.getElementById("closeMyRentalsModal");
  const myRentalsContent = document.getElementById("myRentalsContent");

  // Chat UI
  const messagesBtn = document.getElementById("messagesBtn");
  const chatUnreadBadge = document.getElementById("chatUnreadBadge");
  const chatModalBackdrop = document.getElementById("chatModalBackdrop");
  const closeChatModal = document.getElementById("closeChatModal");
  const chatThreadList = document.getElementById("chatThreadList");
  const chatActiveHeader = document.getElementById("chatActiveHeader");
  const chatMessagesList = document.getElementById("chatMessagesList");
  const chatSendForm = document.getElementById("chatSendForm");
  const chatMessageInput = document.getElementById("chatMessageInput");

  let activeConvId = null;
  let chatPollTimer = null;
  let cachedConversations = [];

  const toastContainer = document.getElementById("toastContainer");

  verifiedCheckbox.checked = state.verifiedOnly;

  // =========================================================================
  // Security & Formatting Helpers
  // =========================================================================

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function safeImageUrl(url, title, category) {
    if (
      typeof url === "string" &&
      (url.startsWith("https://") || url.startsWith("http://") || url.startsWith("/uploads/"))
    ) {
      return url;
    }
    return getFallbackSvgDataUri(title, category);
  }

  function formatINR(amount) {
    return "₹" + Number(amount).toLocaleString("en-IN");
  }

  function getTodayISO(offsetDays = 0) {
    const d = new Date();
    d.setDate(d.getDate() + offsetDays);
    return d.toISOString().split("T")[0];
  }

  function getDurationPricing(pricePerDay) {
    if (state.duration === "weekly") {
      return { amount: Math.round(pricePerDay * 7 * 0.85), unit: "/week" };
    }
    if (state.duration === "monthly") {
      return { amount: Math.round(pricePerDay * 30 * 0.7), unit: "/month" };
    }
    return { amount: pricePerDay, unit: "/day" };
  }

  function computeEstimatedTotal(pricePerDay, days) {
    let base = pricePerDay * days;
    if (days >= 30) base = Math.round(pricePerDay * days * 0.7);
    else if (days >= 7) base = Math.round(pricePerDay * days * 0.85);
    const fee = Math.round(base * 0.08);
    return { base, fee, total: base + fee };
  }

  function showToast(message) {
    const toast = document.createElement("div");
    toast.className = "toast";
    const dot = document.createElement("span");
    dot.className = "toast-dot";
    const text = document.createElement("span");
    text.textContent = message;
    toast.appendChild(dot);
    toast.appendChild(text);
    toastContainer.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = "0";
      toast.style.transform = "translateY(8px)";
      toast.style.transition = "0.2s ease";
      setTimeout(() => toast.remove(), 220);
    }, 3000);
  }

  function getCookie(name) {
    const match = document.cookie.match(new RegExp("(^| )" + name + "=([^;]+)"));
    return match ? decodeURIComponent(match[2]) : "";
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = { ...(options.headers || {}) };
    if (options.body && !headers["Content-Type"]) {
      headers["Content-Type"] = "application/json";
    }
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const csrf = getCookie("rentloop_csrf");
      if (csrf) headers["X-CSRF-Token"] = csrf;
    }

    const res = await fetch(url, {
      ...options,
      credentials: "same-origin",
      headers,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (res.status === 401 && state.user && !url.includes("/api/auth/login")) {
        state.user = null;
        updateAuthUI();
        showToast("Your session expired. Please sign in again.");
      }
      const msg =
        typeof data.detail === "string"
          ? data.detail
          : Array.isArray(data.detail) && data.detail[0]?.msg
          ? data.detail[0].msg
          : "Request failed";
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function closeAllDropdowns() {
    locationMenu.classList.remove("open");
    priceMenu.classList.remove("open");
    radiusMenu.classList.remove("open");
    sortMenu.classList.remove("open");
    notifMenu.classList.remove("open");
    userMenu.classList.remove("open");
    locationBtn.setAttribute("aria-expanded", "false");
    priceBtn.setAttribute("aria-expanded", "false");
    radiusBtn.setAttribute("aria-expanded", "false");
    sortBtn.setAttribute("aria-expanded", "false");
    notifBtn.setAttribute("aria-expanded", "false");
    avatarBtn.setAttribute("aria-expanded", "false");
  }

  // =========================================================================
  // Auth State Management
  // =========================================================================

  function updateAuthUI() {
    if (state.user) {
      authNavBtn.hidden = true;
      userMenuWrapper.hidden = false;
      const parts = state.user.name.trim().split(/\s+/);
      const initials =
        parts.length >= 2
          ? (parts[0][0] + parts[parts.length - 1][0]).toUpperCase()
          : state.user.name.slice(0, 2).toUpperCase();
      avatarInitials.textContent = initials;
      userMenuName.textContent = state.user.name;
      userMenuEmail.textContent = state.user.email;
      if (openAdminBtn) openAdminBtn.hidden = state.user.role !== "admin";
      connectRealtimeWs();
      loadNotifications();
    } else {
      authNavBtn.hidden = false;
      userMenuWrapper.hidden = true;
      if (openAdminBtn) openAdminBtn.hidden = true;
      if (realtimeWs) {
        realtimeWs.close();
        realtimeWs = null;
      }
      state.wishlist.clear();
      updateWishlistBadge();
    }
  }

  function connectRealtimeWs() {
    if (realtimeWs && realtimeWs.readyState <= 1) return;
    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    try {
      realtimeWs = new WebSocket(`${proto}//${window.location.host}/api/ws`);
      realtimeWs.onmessage = (ev) => {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.event === "notification") {
            loadNotifications();
            showToast(msg.notification?.title || "New notification");
          } else if (msg.event === "chat_message") {
            refreshUnreadCount();
            if (!chatModalBackdrop.hidden && activeConvId === msg.message?.conversation_id) {
              loadMessages(activeConvId).catch(() => {});
            }
          }
        } catch {
          // ignore malformed ws frames
        }
      };
    } catch {
      // ignore if ws unsupported
    }
  }

  async function loadNotifications() {
    if (!state.user || !notifList) return;
    try {
      const data = await apiFetch("/api/notifications");
      const list = data.notifications || [];
      const dot = document.querySelector(".notif-dot");
      if (dot) dot.classList.toggle("read", (data.unread_count || 0) === 0);
      if (list.length === 0) {
        notifList.innerHTML = `<p class="modal-subtitle" style="padding:8px;">No notifications yet.</p>`;
        return;
      }
      notifList.innerHTML = list
        .map(
          (n) => `
          <div class="notif-item ${n.is_read ? "" : "unread"}">
            <div class="notif-icon ${n.type === "review" ? "amber" : "teal"}">${n.type === "review" ? "★" : "✓"}</div>
            <div>
              <p class="notif-title">${escapeHtml(n.title)}</p>
              <p class="notif-sub">${escapeHtml(n.body)}</p>
            </div>
          </div>
        `
        )
        .join("");
    } catch {
      // ignore
    }
  }

  function updateWishlistBadge() {
    const count = state.wishlist.size;
    wishlistCountBadge.textContent = String(count);
    wishlistCountBadge.hidden = count === 0;
  }

  async function restoreSession() {
    // Clean up any legacy localStorage token from pre-HttpOnly versions
    localStorage.removeItem(TOKEN_KEY);
    try {
      const providers = await apiFetch("/api/auth/providers");
      const showGoogle = Boolean(providers.google_enabled);
      if (googleSignInBtn) googleSignInBtn.hidden = !showGoogle;
      if (googleAuthDivider) googleAuthDivider.hidden = !showGoogle;
    } catch {
      // ignore
    }

    try {
      const user = await apiFetch("/api/auth/me");
      state.user = user;
      const wl = await apiFetch("/api/wishlist");
      state.wishlist = new Set(wl.item_ids || []);
      updateAuthUI();
      updateWishlistBadge();
      refreshUnreadCount();
    } catch {
      state.user = null;
      updateAuthUI();
    }
  }

  function openAuthModal(tab = "login") {
    authErrorMsg.hidden = true;
    authErrorMsg.textContent = "";
    switchAuthTab(tab);
    authModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
  }

  function switchAuthTab(tab) {
    document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.authTab === tab);
    });
    loginForm.hidden = tab !== "login";
    registerForm.hidden = tab !== "register";
    if (resetPwForm) resetPwForm.hidden = true;
    authErrorMsg.hidden = true;
  }

  // =========================================================================
  // Items Fetching & Rendering (XSS-Safe)
  // =========================================================================

  function ensureLeafletLoaded() {
    if (typeof window.L !== "undefined") return Promise.resolve();
    if (leafletLoadPromise) return leafletLoadPromise;
    leafletLoadPromise = new Promise((resolve, reject) => {
      if (!document.querySelector('link[data-leaflet-css="1"]')) {
        const link = document.createElement("link");
        link.rel = "stylesheet";
        link.href = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.css";
        link.dataset.leafletCss = "1";
        document.head.appendChild(link);
      }
      const script = document.createElement("script");
      script.src = "https://unpkg.com/leaflet@1.9.4/dist/leaflet.js";
      script.async = true;
      script.onload = () => resolve();
      script.onerror = () => {
        leafletLoadPromise = null;
        reject(new Error("Could not load map library"));
      };
      document.head.appendChild(script);
    });
    return leafletLoadPromise;
  }

  async function loadItems() {
    if (itemsAbortController) itemsAbortController.abort();
    itemsAbortController = new AbortController();

    const params = new URLSearchParams();
    if (state.category !== "all") params.set("category", state.category);
    if (state.searchQuery.trim()) params.set("search", state.searchQuery.trim());
    if (state.location !== "All Locations") params.set("city", state.location);
    if (state.priceRange !== "any") params.set("priceRange", state.priceRange);
    if (state.verifiedOnly) params.set("verifiedOnly", "true");
    if (state.sort) params.set("sort", state.sort);
    if (state.maxDistanceKm !== "any") params.set("max_distance_km", String(state.maxDistanceKm));
    if (state.userPin) {
      params.set("user_lat", String(state.userPin.lat));
      params.set("user_lng", String(state.userPin.lng));
    }

    try {
      const data = await apiFetch(`/api/items?${params.toString()}`, {
        signal: itemsAbortController.signal,
      });
      state.items = data.items || [];
      renderListings();
      if (state.viewMode === "map") renderMap();
    } catch (err) {
      if (err.name === "AbortError") return;
      showToast(err.message || "Could not load rental listings");
    }
  }

  async function renderMap() {
    try {
      await ensureLeafletLoaded();
    } catch {
      showToast("Map library could not be loaded right now.");
      return;
    }
    if (!leafletMap) {
      leafletMap = L.map("rentloopMap").setView([12.9716, 77.5946], 12);
      L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        attribution: "&copy; OpenStreetMap contributors",
      }).addTo(leafletMap);
      mapMarkersLayer = L.layerGroup().addTo(leafletMap);
    }
    mapMarkersLayer.clearLayers();

    const bounds = [];
    if (state.userPin) {
      bounds.push([state.userPin.lat, state.userPin.lng]);
      L.circleMarker([state.userPin.lat, state.userPin.lng], {
        radius: 9,
        color: "#0d7a6f",
        fillColor: "#14b8a6",
        fillOpacity: 0.9,
        weight: 3,
      })
        .addTo(mapMarkersLayer)
        .bindPopup(`<strong>You are here</strong><br/>${escapeHtml(state.userPin.label || "Pinned Location")}`);
    }
    state.items.forEach((item) => {
      const lat = Number(item.lat) || 12.9716;
      const lng = Number(item.lng) || 77.5946;
      bounds.push([lat, lng]);
      const pricing = getDurationPricing(item.pricePerDay);

      const marker = L.marker([lat, lng]).addTo(mapMarkersLayer);
      const popupWrap = document.createElement("div");
      popupWrap.style.minWidth = "170px";
      popupWrap.innerHTML = `
        <strong style="display:block;font-size:0.9rem;margin-bottom:3px;">${escapeHtml(item.title)}</strong>
        <div style="font-size:0.8rem;color:#475569;margin-bottom:6px;">${escapeHtml(item.area)} · <strong>${formatINR(pricing.amount)} ${pricing.unit}</strong></div>
      `;
      const viewBtn = document.createElement("button");
      viewBtn.type = "button";
      viewBtn.className = "btn-xs teal";
      viewBtn.textContent = "View & Book";
      viewBtn.addEventListener("click", () => openItemModal(item));
      popupWrap.appendChild(viewBtn);
      marker.bindPopup(popupWrap);
    });

    setTimeout(() => {
      leafletMap.invalidateSize();
      if (bounds.length > 0) {
        leafletMap.fitBounds(bounds, { padding: [36, 36], maxZoom: 13 });
      }
    }, 60);
  }

  function renderListings() {
    const items = state.items;
    listingsGrid.innerHTML = "";
    resultsCount.textContent = `Showing ${items.length} ${items.length === 1 ? "item" : "items"}`;

    if (items.length === 0) {
      listingsGrid.style.display = "none";
      mapViewSection.hidden = true;
      emptyState.hidden = false;
      return;
    }

    listingsGrid.style.display = state.viewMode === "grid" ? "grid" : "none";
    mapViewSection.hidden = state.viewMode !== "map";
    emptyState.hidden = true;

    const frag = document.createDocumentFragment();
    items.forEach((item, idx) => {
      const pricing = getDurationPricing(item.pricePerDay);
      const isSaved = state.wishlist.has(item.id);
      const badgeClass = item.badge === "Instant Rent" ? "badge-instant" : "badge-available";
      const imgSrc = safeImageUrl(item.image, item.title, item.category);
      const fallbackSrc = getFallbackSvgDataUri(item.title, item.category);
      const imgLoadingAttr = idx < 4 ? 'loading="eager" fetchpriority="high"' : 'loading="lazy"';

      const card = document.createElement("article");
      card.className = "rental-card";
      card.setAttribute("tabindex", "0");
      card.dataset.id = item.id;

      card.innerHTML = `
        <div class="card-media">
          <img src="${escapeHtml(imgSrc)}" alt="${escapeHtml(item.title)}" ${imgLoadingAttr} decoding="async" />
          <span class="card-badge ${badgeClass}">${escapeHtml(item.badge)}</span>
          <button
            class="wishlist-btn ${isSaved ? "saved" : ""}"
            aria-label="${isSaved ? "Remove from saved" : "Save item"}"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
              <path d="M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z"></path>
            </svg>
          </button>
        </div>
        <div class="card-body">
          <div class="card-top-row">
            <div class="card-title-wrap">
              <h2 class="card-title" title="${escapeHtml(item.title)}">${escapeHtml(item.title)}</h2>
              ${
                item.verifiedOwner
                  ? `<svg class="verified-icon" viewBox="0 0 24 24" fill="currentColor" title="Verified Owner">
                      <path d="M12 2C6.48 2 2 6.48 2 12s4.48 10 10 10 10-4.48 10-10S17.52 2 12 2zm-1.2 14.5l-4.2-4.2 1.4-1.4 2.8 2.8 5.6-5.6 1.4 1.4-7 7z"/>
                    </svg>`
                  : ""
              }
            </div>
            <div class="card-rating">
              <span class="star">★</span>
              <span>${Number(item.rating).toFixed(1)}</span>
              <span class="reviews">(${Number(item.reviews)})</span>
            </div>
          </div>
          <div class="card-bottom-row">
            <div class="card-location">
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"></path>
                <circle cx="12" cy="10" r="3"></circle>
              </svg>
              <span>${escapeHtml(item.area)} • ${Number(item.distanceKm)} km</span>
            </div>
            <div class="card-price">${formatINR(pricing.amount)} <span>${pricing.unit}</span></div>
          </div>
        </div>
      `;

      const imgEl = card.querySelector("img");
      imgEl.addEventListener("error", () => {
        imgEl.src = fallbackSrc;
      });

      const wishlistBtn = card.querySelector(".wishlist-btn");
      wishlistBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        toggleWishlist(item.id, item.title);
      });

      card.addEventListener("click", () => openItemModal(item));
      card.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          openItemModal(item);
        }
      });

      frag.appendChild(card);
    });
    listingsGrid.appendChild(frag);
  }

  async function toggleWishlist(id, title) {
    if (!state.user) {
      showToast("Please sign in to save items to your wishlist.");
      openAuthModal("login");
      return;
    }

    try {
      const res = await apiFetch(`/api/wishlist/${encodeURIComponent(id)}`, {
        method: "POST",
      });
      if (res.saved) {
        state.wishlist.add(id);
        showToast(`Saved "${title}" to your rentals`);
      } else {
        state.wishlist.delete(id);
        showToast(`Removed "${title}" from saved items`);
      }
      updateWishlistBadge();
      renderListings();
    } catch (err) {
      showToast(err.message);
    }
  }

  // =========================================================================
  // Quick-View & Real Booking Modal
  // =========================================================================

  function openActionModal(title, subtitle, bodyHtml, onMount) {
    actionModalTitle.textContent = title;
    actionModalSubtitle.textContent = subtitle || "";
    actionModalBody.innerHTML = bodyHtml;
    actionModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
    if (onMount) onMount(actionModalBody);
  }

  async function uploadSingleFile(file) {
    const csrf = getCookie("rentloop_csrf");
    const fd = new FormData();
    fd.append("file", file);
    const res = await fetch("/api/uploads/image", {
      method: "POST",
      credentials: "same-origin",
      headers: csrf ? { "X-CSRF-Token": csrf } : {},
      body: fd,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || "Photo upload failed");
    return data.image_url;
  }

  const POLICIES = {
    terms: {
      title: "Terms of Service",
      body: "RentLoop connects verified owners and renters for short-term peer-to-peer rentals. Both parties must verify pickup and return via the 4-digit OTP handover flow. Commercial resale, sub-renting, or fraudulent listings result in immediate account suspension.",
    },
    privacy: {
      title: "Privacy Policy",
      body: "RentLoop collects only the account, location, and transaction data required to operate rentals safely. Uploaded listing photos have EXIF/GPS metadata stripped automatically. Passwords are stored as bcrypt hashes and sessions use HttpOnly cookies.",
    },
    cancellation: {
      title: "Cancellation & Refund Rules",
      body: "Renters may cancel pending or approved bookings prior to pickup. If payment was already captured, cancellations trigger an automatic full refund recorded in your booking receipt and audit trail.",
    },
    damage: {
      title: "Damage & Security Deposit Policy",
      body: "Security deposits are held in escrow until Return OTP verification. Owners may release a full refund or document a partial deduction with condition notes/photos. Renters may open a formal dispute for RentLoop Admin moderation review.",
    },
  };

  function openPolicyModal(key) {
    const p = POLICIES[key] || POLICIES.terms;
    openActionModal(
      p.title,
      "RentLoop Trust & Legal Framework",
      `<p class="modal-desc" style="margin-bottom:16px;">${escapeHtml(p.body)}</p>
       <button type="button" class="btn-primary" id="policyOkBtn" style="width:100%;">Understood</button>`,
      (el) => {
        el.querySelector("#policyOkBtn").addEventListener("click", () => {
          actionModalBackdrop.hidden = true;
          if (receiptModalBackdrop.hidden && itemModalBackdrop.hidden) {
            document.body.style.overflow = "";
          }
        });
      }
    );
  }

  function trackRecentlyViewed(item) {
    try {
      const key = "rentloop_recent";
      const list = JSON.parse(localStorage.getItem(key) || "[]").filter((x) => x.id !== item.id);
      list.unshift({
        id: item.id,
        title: item.title,
        area: item.area,
        pricePerDay: item.pricePerDay,
        category: item.category,
        image: item.image,
      });
      localStorage.setItem(key, JSON.stringify(list.slice(0, 6)));
      renderRecentlyViewed();
    } catch {
      // ignore storage errors
    }
  }

  function renderRecentlyViewed() {
    if (!recentlyViewedSection || !recentlyViewedGrid) return;
    try {
      const list = JSON.parse(localStorage.getItem("rentloop_recent") || "[]");
      if (list.length === 0) {
        recentlyViewedSection.hidden = true;
        return;
      }
      recentlyViewedSection.hidden = false;
      recentlyViewedGrid.innerHTML = "";
      list.forEach((entry) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "mini-item-card";
        const imgSrc = safeImageUrl(entry.image, entry.title, entry.category);
        btn.innerHTML = `
          <img src="${escapeHtml(imgSrc)}" alt="${escapeHtml(entry.title)}" />
          <div class="mini-item-info">
            <div class="mini-item-title">${escapeHtml(entry.title)}</div>
            <div class="mini-item-sub">${escapeHtml(entry.area)} · ${formatINR(entry.pricePerDay)}/day</div>
          </div>
        `;
        btn.addEventListener("click", () => {
          const found = state.items.find((it) => it.id === entry.id);
          if (found) openItemModal(found);
        });
        recentlyViewedGrid.appendChild(btn);
      });
    } catch {
      recentlyViewedSection.hidden = true;
    }
  }

  function openItemModal(item) {
    trackRecentlyViewed(item);
    const startDefault = getTodayISO(1);
    const endDefault = getTodayISO(2);
    const gallery = (item.images && item.images.length > 0 ? item.images : [item.image]).map(
      (u) => safeImageUrl(u, item.title, item.category)
    );
    const fallbackSrc = getFallbackSvgDataUri(item.title, item.category);
    const isOwner = state.user && state.user.id === item.owner_id;
    let activeImgIndex = 0;

    itemModalBody.innerHTML = `
      <div class="modal-media">
        <img id="modalMainImg" src="${escapeHtml(gallery[0])}" alt="${escapeHtml(item.title)}" />
        ${
          gallery.length > 1
            ? `<button type="button" class="carousel-arrow prev" id="carouselPrev" aria-label="Previous photo">‹</button>
               <button type="button" class="carousel-arrow next" id="carouselNext" aria-label="Next photo">›</button>
               <div class="carousel-dots" id="carouselDots">
                 ${gallery
                   .map(
                     (_, idx) =>
                       `<button type="button" class="carousel-dot ${idx === 0 ? "active" : ""}" data-slide="${idx}" aria-label="Photo ${idx + 1}"></button>`
                   )
                   .join("")}
               </div>`
            : ""
        }
      </div>
      <div class="modal-details">
        <div class="modal-meta-badges">
          <span class="pill-tag teal">${escapeHtml(item.badge)}</span>
          <span class="pill-tag slate">${escapeHtml(item.area)} • ${Number(item.distanceKm)} km</span>
          <span class="pill-tag slate" id="modalViewsBadge">👁 ${Number(item.viewsCount || 0)} views · ⚡ ${escapeHtml(item.responseTime || "< 15 min")}</span>
        </div>
        <h2 id="modalItemTitle">${escapeHtml(item.title)}</h2>
        <div class="modal-owner-row">
          <div>
            <button type="button" class="text-btn" id="viewOwnerProfileBtn" style="font-size:0.88rem;padding:0;color:var(--text-primary);">
              <strong>${escapeHtml(item.ownerName)}</strong>
            </button>
            ${item.verifiedOwner ? " · <span style='color:#0284c7;font-weight:600;'>Verified Owner</span>" : ""}
          </div>
          <div style="display:flex;align-items:center;gap:10px;">
            <span>★ ${Number(item.rating).toFixed(1)} (${Number(item.reviews)})</span>
            ${!isOwner ? `<button type="button" class="text-btn" id="reportItemBtn" style="color:#b91c1c;">Report</button>` : ""}
          </div>
        </div>
        <p class="modal-desc">${escapeHtml(item.description)}</p>

        <div class="date-range-grid">
          <div class="form-group">
            <label for="bookingStartDate">Start Date</label>
            <input type="date" id="bookingStartDate" min="${getTodayISO(0)}" value="${startDefault}" />
          </div>
          <div class="form-group">
            <label for="bookingEndDate">End Date</label>
            <input type="date" id="bookingEndDate" min="${getTodayISO(1)}" value="${endDefault}" />
          </div>
        </div>

        ${
          item.deliveryAvailable
            ? `<div class="delivery-option-grid" id="deliveryModeGrid">
                 <button type="button" class="delivery-btn active" data-delivery="pickup">Self Pickup — Free</button>
                 <button type="button" class="delivery-btn" data-delivery="delivery">Doorstep Delivery (+${formatINR(item.deliveryFee)})</button>
               </div>`
            : `<div class="pin-coords-badge">Handover: Self Pickup (Free)</div>`
        }

        <div class="avail-calendar" id="availCalendar">
          <div class="cal-header">
            <button type="button" class="cal-nav-btn" id="calPrevBtn" aria-label="Previous month">‹</button>
            <span class="cal-month-label" id="calMonthLabel">Loading...</span>
            <button type="button" class="cal-nav-btn" id="calNextBtn" aria-label="Next month">›</button>
          </div>
          <div class="cal-weekdays">
            <span>Su</span><span>Mo</span><span>Tu</span><span>We</span><span>Th</span><span>Fr</span><span>Sa</span>
          </div>
          <div class="cal-days" id="calDaysGrid"></div>
          <div class="cal-legend">
            <span class="cal-legend-item"><span class="cal-dot selected"></span>Selected</span>
            <span class="cal-legend-item"><span class="cal-dot booked"></span>Booked</span>
          </div>
        </div>

        <div class="modal-pricing-box" id="modalPricingBox"></div>

        <div style="display:flex; gap:10px;">
          <button class="btn-primary" id="confirmRentBtn" style="flex:1; height:44px; font-size:0.95rem;">
            ${item.badge === "Instant Rent" ? "Book Instant Rent" : "Send Rental Request"}
          </button>
          ${
            isOwner
              ? `<button class="btn-danger-outline" id="deleteItemBtn" type="button">Delete</button>`
              : `<button class="btn-secondary" id="chatOwnerBtn" type="button" style="height:44px;">Chat</button>`
          }
        </div>

        <div class="reviews-section">
          <div class="owner-section-title" style="margin:0;">Verified Reviews</div>
          <div class="reviews-list" id="itemReviewsList">
            <p class="modal-subtitle">Loading reviews...</p>
          </div>
        </div>

        <div class="reviews-section" id="similarItemsWrap" hidden>
          <div class="owner-section-title" style="margin:0 0 8px;">Similar Items Nearby</div>
          <div class="similar-items-grid" id="similarItemsGrid"></div>
        </div>
      </div>
    `;

    const modalImg = itemModalBody.querySelector("#modalMainImg");
    modalImg.addEventListener("error", () => {
      modalImg.src = fallbackSrc;
    });

    if (gallery.length > 1) {
      const updateSlide = (idx) => {
        activeImgIndex = (idx + gallery.length) % gallery.length;
        modalImg.src = gallery[activeImgIndex];
        itemModalBody.querySelectorAll(".carousel-dot").forEach((d, i) => {
          d.classList.toggle("active", i === activeImgIndex);
        });
      };
      itemModalBody
        .querySelector("#carouselPrev")
        .addEventListener("click", () => updateSlide(activeImgIndex - 1));
      itemModalBody
        .querySelector("#carouselNext")
        .addEventListener("click", () => updateSlide(activeImgIndex + 1));
      itemModalBody.querySelectorAll(".carousel-dot").forEach((dot) => {
        dot.addEventListener("click", () => updateSlide(Number(dot.dataset.slide)));
      });
    }

    const startInput = document.getElementById("bookingStartDate");
    const endInput = document.getElementById("bookingEndDate");
    const pricingBox = document.getElementById("modalPricingBox");
    const confirmRentBtn = document.getElementById("confirmRentBtn");
    const calMonthLabel = document.getElementById("calMonthLabel");
    const calDaysGrid = document.getElementById("calDaysGrid");
    const calPrevBtn = document.getElementById("calPrevBtn");
    const calNextBtn = document.getElementById("calNextBtn");

    let bookedRanges = [];
    let selectedDeliveryMode = "pickup";
    const nowDate = new Date();
    let calYear = nowDate.getFullYear();
    let calMonth = nowDate.getMonth();
    let pickStep = 0; // 0 = next click sets start, 1 = next click sets end

    function isDateBooked(isoDate) {
      return bookedRanges.some(
        (r) => isoDate >= r.start_date && isoDate < r.end_date
      );
    }

    function rangeHasOverlap(startIso, endIso) {
      return bookedRanges.some(
        (r) => startIso < r.end_date && endIso > r.start_date
      );
    }

    function renderCalendar() {
      const monthNames = [
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December",
      ];
      calMonthLabel.textContent = `${monthNames[calMonth]} ${calYear}`;
      calDaysGrid.innerHTML = "";

      const firstDay = new Date(calYear, calMonth, 1).getDay();
      const daysInMonth = new Date(calYear, calMonth + 1, 0).getDate();
      const todayIso = getTodayISO(0);
      const selStart = startInput.value;
      const selEnd = endInput.value;

      for (let i = 0; i < firstDay; i++) {
        const spacer = document.createElement("span");
        calDaysGrid.appendChild(spacer);
      }

      for (let day = 1; day <= daysInMonth; day++) {
        const mm = String(calMonth + 1).padStart(2, "0");
        const dd = String(day).padStart(2, "0");
        const iso = `${calYear}-${mm}-${dd}`;

        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "cal-day";
        btn.textContent = String(day);

        const isPast = iso < todayIso;
        const booked = isDateBooked(iso);

        if (isPast) {
          btn.classList.add("past");
          btn.disabled = true;
        } else if (booked) {
          btn.classList.add("booked");
          btn.disabled = true;
          btn.title = "Already booked";
        } else {
          if (iso === selStart || iso === selEnd) {
            btn.classList.add("selected");
          } else if (selStart && selEnd && iso > selStart && iso < selEnd) {
            btn.classList.add("in-range");
          }

          btn.addEventListener("click", () => {
            if (pickStep === 0 || iso <= startInput.value) {
              startInput.value = iso;
              const nextDay = new Date(iso + "T00:00:00");
              nextDay.setDate(nextDay.getDate() + 1);
              endInput.value = nextDay.toISOString().split("T")[0];
              pickStep = 1;
            } else {
              endInput.value = iso;
              pickStep = 0;
            }
            updatePricingBreakdown();
            renderCalendar();
          });
        }

        calDaysGrid.appendChild(btn);
      }
    }

    function updatePricingBreakdown() {
      const s = new Date(startInput.value);
      const e = new Date(endInput.value);
      const diffDays = Math.round((e - s) / (1000 * 60 * 60 * 24));
      if (!Number.isFinite(diffDays) || diffDays <= 0) {
        pricingBox.innerHTML = `<div class="pricing-row" style="color:#b91c1c;margin:0;">Select an end date after the start date.</div>`;
        confirmRentBtn.disabled = true;
        return;
      }
      if (rangeHasOverlap(startInput.value, endInput.value)) {
        pricingBox.innerHTML = `<div class="pricing-row" style="color:#b91c1c;margin:0;">Selected dates include already-booked days. Please choose another range.</div>`;
        confirmRentBtn.disabled = true;
        return;
      }
      confirmRentBtn.disabled = false;
      const calc = computeEstimatedTotal(item.pricePerDay, diffDays);
      const delivFee =
        selectedDeliveryMode === "delivery" && item.deliveryAvailable ? Number(item.deliveryFee || 0) : 0;
      const grandRental = calc.total + delivFee;
      pricingBox.innerHTML = `
        <div class="pricing-row">
          <span>${formatINR(item.pricePerDay)} × ${diffDays} ${diffDays === 1 ? "day" : "days"}</span>
          <span>${formatINR(calc.base)}</span>
        </div>
        ${
          delivFee > 0
            ? `<div class="pricing-row"><span>Doorstep Delivery Fee</span><span>${formatINR(delivFee)}</span></div>`
            : ""
        }
        <div class="pricing-row">
          <span>Refundable security deposit</span>
          <span>${formatINR(item.deposit)}</span>
        </div>
        <div class="pricing-row">
          <span>RentLoop protection &amp; service fee (8%)</span>
          <span>${formatINR(calc.fee)}</span>
        </div>
        <div class="pricing-row total">
          <span>Estimated rental total</span>
          <span>${formatINR(grandRental)}</span>
        </div>
      `;
    }

    const delivGrid = document.getElementById("deliveryModeGrid");
    if (delivGrid) {
      delivGrid.querySelectorAll("[data-delivery]").forEach((btn) => {
        btn.addEventListener("click", () => {
          selectedDeliveryMode = btn.dataset.delivery;
          delivGrid.querySelectorAll("[data-delivery]").forEach((b) =>
            b.classList.toggle("active", b === btn)
          );
          updatePricingBreakdown();
        });
      });
    }

    // Populate Similar Items Nearby
    const similar = state.items
      .filter((it) => it.id !== item.id && (it.category === item.category || it.area === item.area))
      .slice(0, 3);
    const simWrap = document.getElementById("similarItemsWrap");
    const simGrid = document.getElementById("similarItemsGrid");
    if (similar.length > 0 && simWrap && simGrid) {
      simWrap.hidden = false;
      simGrid.innerHTML = "";
      similar.forEach((s) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "mini-item-card";
        b.innerHTML = `
          <img src="${escapeHtml(safeImageUrl(s.image, s.title, s.category))}" alt="${escapeHtml(s.title)}" />
          <div class="mini-item-info">
            <div class="mini-item-title">${escapeHtml(s.title)}</div>
            <div class="mini-item-sub">${escapeHtml(s.area)} · ${formatINR(s.pricePerDay)}/day</div>
          </div>
        `;
        b.addEventListener("click", () => openItemModal(s));
        simGrid.appendChild(b);
      });
    }

    calPrevBtn.addEventListener("click", () => {
      calMonth -= 1;
      if (calMonth < 0) {
        calMonth = 11;
        calYear -= 1;
      }
      renderCalendar();
    });

    calNextBtn.addEventListener("click", () => {
      calMonth += 1;
      if (calMonth > 11) {
        calMonth = 0;
        calYear += 1;
      }
      renderCalendar();
    });

    startInput.addEventListener("change", () => {
      updatePricingBreakdown();
      renderCalendar();
    });
    endInput.addEventListener("change", () => {
      updatePricingBreakdown();
      renderCalendar();
    });

    renderCalendar();
    updatePricingBreakdown();

    apiFetch(`/api/items/${encodeURIComponent(item.id)}/availability`)
      .then((res) => {
        bookedRanges = res.booked_ranges || [];
        renderCalendar();
        updatePricingBreakdown();
      })
      .catch(() => {});

    apiFetch(`/api/items/${encodeURIComponent(item.id)}/view`, { method: "POST" })
      .then((res) => {
        const vb = document.getElementById("modalViewsBadge");
        if (vb && res.views_count !== undefined) {
          vb.textContent = `👁 ${res.views_count} views · ⚡ ${item.responseTime || "< 15 min"}`;
        }
      })
      .catch(() => {});

    const reviewsContainer = document.getElementById("itemReviewsList");
    apiFetch(`/api/items/${encodeURIComponent(item.id)}/reviews`)
      .then((res) => {
        const revs = res.reviews || [];
        if (revs.length === 0) {
          reviewsContainer.innerHTML = `<p class="modal-subtitle">No verified reviews yet.</p>`;
          return;
        }
        reviewsContainer.innerHTML = revs
          .map(
            (r) => `
            <div class="review-card">
              <div class="review-card-top">
                <span>${escapeHtml(r.reviewer_name)}</span>
                <span style="color:#f59e0b;">${"★".repeat(r.rating)}</span>
              </div>
              <p>${escapeHtml(r.comment)}</p>
            </div>
          `
          )
          .join("");
      })
      .catch(() => {
        reviewsContainer.innerHTML = `<p class="modal-subtitle">Could not load reviews.</p>`;
      });

    itemModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";

    const bookingIdemKey = `bk-${item.id}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
    document.getElementById("confirmRentBtn").addEventListener("click", async () => {
      if (!state.user) {
        closeModals();
        showToast("Please sign in to complete your booking.");
        openAuthModal("login");
        return;
      }
      confirmRentBtn.disabled = true;
      try {
        const res = await apiFetch("/api/bookings", {
          method: "POST",
          headers: { "Idempotency-Key": bookingIdemKey },
          body: JSON.stringify({
            item_id: item.id,
            start_date: startInput.value,
            end_date: endInput.value,
            delivery_mode: selectedDeliveryMode,
          }),
        });
        closeModals();
        showToast(
          `Booking ${res.booking.status}! Total: ${formatINR(res.booking.total_price)}`
        );
      } catch (err) {
        showToast(err.message);
        confirmRentBtn.disabled = false;
      }
    });

    const viewOwnerBtn = document.getElementById("viewOwnerProfileBtn");
    if (viewOwnerBtn) {
      viewOwnerBtn.addEventListener("click", () => {
        closeModals();
        openOwnerProfileModal(item.owner_id);
      });
    }

    const reportItemBtn = document.getElementById("reportItemBtn");
    if (reportItemBtn) {
      reportItemBtn.addEventListener("click", () => {
        if (!state.user) {
          closeModals();
          showToast("Please sign in to report a listing.");
          openAuthModal("login");
          return;
        }
        pendingReportTarget = { type: "listing", id: item.id };
        closeModals();
        reportModalBackdrop.hidden = false;
        document.body.style.overflow = "hidden";
      });
    }

    const chatOwnerBtn = document.getElementById("chatOwnerBtn");
    if (chatOwnerBtn) {
      chatOwnerBtn.addEventListener("click", async () => {
        if (!state.user) {
          closeModals();
          showToast("Please sign in to chat with the owner.");
          openAuthModal("login");
          return;
        }
        try {
          const res = await apiFetch("/api/conversations", {
            method: "POST",
            body: JSON.stringify({ item_id: item.id }),
          });
          closeModals();
          await openChatModal(res.conversation.id);
        } catch (err) {
          showToast(err.message);
        }
      });
    }

    const deleteBtn = document.getElementById("deleteItemBtn");
    if (deleteBtn) {
      deleteBtn.addEventListener("click", async () => {
        try {
          await apiFetch(`/api/items/${encodeURIComponent(item.id)}`, {
            method: "DELETE",
          });
          closeModals();
          showToast(`Deleted "${item.title}"`);
          await loadItems();
        } catch (err) {
          showToast(err.message);
        }
      });
    }
  }

  // =========================================================================
  // My Rentals Modal (Bookings + Saved Items)
  // =========================================================================

  async function openMyRentalsModal() {
    if (!state.user) {
      showToast("Please sign in to view your bookings and saved items.");
      openAuthModal("login");
      return;
    }
    myRentalsModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
    await renderMyRentalsTab(state.activeRentalsTab);
  }

  async function renderMyRentalsTab(tab) {
    state.activeRentalsTab = tab;
    document.querySelectorAll("[data-rentals-tab]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.rentalsTab === tab);
    });
    myRentalsContent.innerHTML = `<p class="modal-subtitle">Loading...</p>`;

    try {
      if (tab === "bookings") {
        const data = await apiFetch("/api/bookings/my");
        const bookings = data.bookings || [];
        if (bookings.length === 0) {
          myRentalsContent.innerHTML = `<p class="modal-subtitle">You haven't made any bookings yet. Click any item to book!</p>`;
          return;
        }
        myRentalsContent.innerHTML = bookings
          .map(
            (b) => `
            <div class="booking-row">
              <div class="booking-row-main">
                <div class="booking-row-title">${escapeHtml(b.item_title)}</div>
                <div class="booking-row-meta">${escapeHtml(b.start_date)} → ${escapeHtml(b.end_date)} · ${escapeHtml(b.item_area)}</div>
                ${b.status === "approved" && b.pickup_otp ? `<span class="otp-pill">Pickup OTP: ${escapeHtml(b.pickup_otp)}</span>` : ""}
              </div>
              <div class="booking-row-right">
                <span class="status-pill ${escapeHtml(b.status)}">${escapeHtml(b.status)}</span>
                <strong>${formatINR(b.total_price)}</strong>
                <div class="action-btn-group">
                  <button class="btn-xs" data-view-agreement="${escapeHtml(b.id)}">Agreement</button>
                  ${
                    b.status === "approved" || b.status === "active"
                      ? `<button class="btn-xs" data-extend-booking="${escapeHtml(b.id)}" data-curr-end="${escapeHtml(b.end_date)}">Extend</button>
                         <button class="btn-xs" data-handover-booking="${escapeHtml(b.id)}">Handover</button>`
                      : ""
                  }
                  ${
                    b.status === "active"
                      ? `<button class="btn-xs teal" data-verify-return="${escapeHtml(b.id)}">Return OTP</button>`
                      : ""
                  }
                  ${
                    b.payment_status === "deposit_partial_refund" || b.payment_status === "captured"
                      ? `<button class="btn-xs danger" data-dispute-booking="${escapeHtml(b.id)}">Dispute</button>`
                      : ""
                  }
                  ${
                    !b.payment_status && b.status !== "cancelled" && b.status !== "rejected"
                      ? `<button class="btn-xs teal" data-pay-booking="${escapeHtml(b.id)}" data-pay-title="${escapeHtml(b.item_title)}" data-pay-total="${b.total_price}" data-pay-deposit="${b.item_deposit || 0}">Pay Now</button>`
                      : b.payment_status
                      ? `<button class="btn-xs" data-view-receipt="${escapeHtml(b.id)}">Receipt</button>`
                      : ""
                  }
                  ${
                    b.status === "completed" && !b.has_review
                      ? `<button class="btn-xs teal" data-review-booking="${escapeHtml(b.id)}" data-review-title="${escapeHtml(b.item_title)}">Review ★</button>`
                      : ""
                  }
                  ${
                    b.status === "pending" || b.status === "approved"
                      ? `<button class="btn-xs danger" data-booking-action="cancelled" data-booking-id="${escapeHtml(b.id)}">Cancel</button>`
                      : ""
                  }
                </div>
              </div>
            </div>
          `
          )
          .join("");

        myRentalsContent.querySelectorAll("[data-pay-booking]").forEach((btn) => {
          btn.addEventListener("click", () => {
            openCheckoutModal({
              id: btn.dataset.payBooking,
              item_title: btn.dataset.payTitle,
              total_price: Number(btn.dataset.payTotal),
              item_deposit: Number(btn.dataset.payDeposit),
            });
          });
        });

        myRentalsContent.querySelectorAll("[data-view-receipt]").forEach((btn) => {
          btn.addEventListener("click", () => openReceiptModal(btn.dataset.viewReceipt));
        });

        myRentalsContent.querySelectorAll("[data-view-agreement]").forEach((btn) => {
          btn.addEventListener("click", () => openAgreementModal(btn.dataset.viewAgreement));
        });

        myRentalsContent.querySelectorAll("[data-verify-return]").forEach((btn) => {
          btn.addEventListener("click", () => {
            openActionModal(
              "Verify Return OTP",
              "Enter the 4-digit Return OTP provided by the owner to complete the handover.",
              `<form id="returnOtpForm" class="list-form">
                 <div class="form-group"><label>4-Digit Return OTP</label><input type="text" id="actOtp" maxlength="6" placeholder="1234" required /></div>
                 <div class="form-group"><label>Return Condition Notes</label><textarea id="actNotes" rows="2" placeholder="Item returned cleanly..."></textarea></div>
                 <button type="submit" class="btn-primary" style="width:100%;">Confirm Return</button>
               </form>`,
              (el) => {
                el.querySelector("#returnOtpForm").addEventListener("submit", async (e) => {
                  e.preventDefault();
                  try {
                    await apiFetch(`/api/bookings/${encodeURIComponent(btn.dataset.verifyReturn)}/verify-return`, {
                      method: "POST",
                      body: JSON.stringify({
                        otp: el.querySelector("#actOtp").value.trim(),
                        notes: el.querySelector("#actNotes").value.trim(),
                      }),
                    });
                    actionModalBackdrop.hidden = true;
                    showToast("Return verified! Rental marked completed.");
                    await renderMyRentalsTab("bookings");
                  } catch (err) {
                    showToast(err.message);
                  }
                });
              }
            );
          });
        });

        myRentalsContent.querySelectorAll("[data-extend-booking]").forEach((btn) => {
          btn.addEventListener("click", () => {
            const currEnd = btn.dataset.currEnd;
            const nextMin = new Date(currEnd + "T00:00:00");
            nextMin.setDate(nextMin.getDate() + 1);
            const minIso = nextMin.toISOString().split("T")[0];
            openActionModal(
              "Extend Rental",
              `Current end date: ${currEnd}. Server will verify availability and calculate extension rate.`,
              `<form id="extendForm" class="list-form">
                 <div class="form-group"><label>New End Date</label><input type="date" id="actNewEnd" min="${minIso}" value="${minIso}" required /></div>
                 <button type="submit" class="btn-primary" style="width:100%;">Confirm Extension</button>
               </form>`,
              (el) => {
                el.querySelector("#extendForm").addEventListener("submit", async (e) => {
                  e.preventDefault();
                  try {
                    const res = await apiFetch(`/api/bookings/${encodeURIComponent(btn.dataset.extendBooking)}/extend`, {
                      method: "POST",
                      body: JSON.stringify({ new_end_date: el.querySelector("#actNewEnd").value }),
                    });
                    actionModalBackdrop.hidden = true;
                    showToast(`Extended by ${res.extra_days} day(s) (+${formatINR(res.extra_cost)})!`);
                    await renderMyRentalsTab("bookings");
                  } catch (err) {
                    showToast(err.message);
                  }
                });
              }
            );
          });
        });

        myRentalsContent.querySelectorAll("[data-handover-booking]").forEach((btn) => {
          btn.addEventListener("click", () => {
            openActionModal(
              "Handover Condition Log",
              "Upload a condition photo & notes to protect your security deposit.",
              `<form id="handoverForm" class="list-form">
                 <div class="form-group"><label>Condition Notes</label><textarea id="actHoNotes" rows="2" placeholder="Scratches, accessories verified, battery level..." required></textarea></div>
                 <div class="form-group"><label>Condition Photo (optional)</label><input type="file" id="actHoPhoto" accept="image/jpeg,image/png,image/webp" /></div>
                 <button type="submit" class="btn-primary" style="width:100%;">Save Handover Proof</button>
               </form>`,
              (el) => {
                el.querySelector("#handoverForm").addEventListener("submit", async (e) => {
                  e.preventDefault();
                  try {
                    const f = el.querySelector("#actHoPhoto").files[0];
                    const photoUrl = f ? await uploadSingleFile(f) : "";
                    await apiFetch(`/api/bookings/${encodeURIComponent(btn.dataset.handoverBooking)}/handover`, {
                      method: "POST",
                      body: JSON.stringify({
                        handover_notes: el.querySelector("#actHoNotes").value.trim(),
                        handover_photo_url: photoUrl,
                      }),
                    });
                    actionModalBackdrop.hidden = true;
                    showToast("Handover proof saved!");
                  } catch (err) {
                    showToast(err.message);
                  }
                });
              }
            );
          });
        });

        myRentalsContent.querySelectorAll("[data-dispute-booking]").forEach((btn) => {
          btn.addEventListener("click", () => {
            openActionModal(
              "Raise Deposit Dispute",
              "Explain why you are disputing a deposit deduction. RentLoop Admin will review.",
              `<form id="disputeForm" class="list-form">
                 <div class="form-group"><label>Dispute Reason &amp; Proof Details</label><textarea id="actDispReason" rows="3" minlength="5" placeholder="Describe item condition at return and why the deduction is unfair..." required></textarea></div>
                 <button type="submit" class="btn-primary" style="width:100%;">Submit Dispute</button>
               </form>`,
              (el) => {
                el.querySelector("#disputeForm").addEventListener("submit", async (e) => {
                  e.preventDefault();
                  try {
                    await apiFetch(`/api/bookings/${encodeURIComponent(btn.dataset.disputeBooking)}/dispute`, {
                      method: "POST",
                      body: JSON.stringify({ reason: el.querySelector("#actDispReason").value.trim() }),
                    });
                    actionModalBackdrop.hidden = true;
                    showToast("Dispute submitted for Admin review!");
                    await renderMyRentalsTab("bookings");
                  } catch (err) {
                    showToast(err.message);
                  }
                });
              }
            );
          });
        });

        myRentalsContent.querySelectorAll("[data-review-booking]").forEach((btn) => {
          btn.addEventListener("click", () =>
            openReviewModal(btn.dataset.reviewBooking, btn.dataset.reviewTitle)
          );
        });

        myRentalsContent.querySelectorAll("[data-booking-action]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            try {
              await apiFetch(
                `/api/bookings/${encodeURIComponent(btn.dataset.bookingId)}/status`,
                {
                  method: "PATCH",
                  body: JSON.stringify({ status: btn.dataset.bookingAction }),
                }
              );
              showToast("Booking cancelled");
              await renderMyRentalsTab("bookings");
            } catch (err) {
              showToast(err.message);
            }
          });
        });
      } else if (tab === "saved") {
        const data = await apiFetch("/api/wishlist");
        const items = data.items || [];
        if (items.length === 0) {
          myRentalsContent.innerHTML = `<p class="modal-subtitle">No saved items yet. Click the heart icon on any listing!</p>`;
          return;
        }
        myRentalsContent.innerHTML = items
          .map(
            (it) => `
            <div class="booking-row">
              <div class="booking-row-main">
                <div class="booking-row-title">${escapeHtml(it.title)}</div>
                <div class="booking-row-meta">${escapeHtml(it.area)} · ${escapeHtml(it.category)}</div>
              </div>
              <div class="booking-row-right">
                <strong>${formatINR(it.price_per_day)} /day</strong>
              </div>
            </div>
          `
          )
          .join("");
      } else if (tab === "alerts") {
        const data = await apiFetch("/api/saved-searches");
        const alerts = data.saved_searches || [];
        if (alerts.length === 0) {
          myRentalsContent.innerHTML = `<p class="modal-subtitle">No saved search alerts yet. Click "🔔 Save Alert" on the marketplace to get notified of new matching listings!</p>`;
          return;
        }
        myRentalsContent.innerHTML = alerts
          .map(
            (a) => `
            <div class="booking-row">
              <div class="booking-row-main">
                <div class="booking-row-title">${escapeHtml(a.query || "All keywords")} · ${escapeHtml(a.category)}</div>
                <div class="booking-row-meta">${a.max_distance_km ? `Within ${a.max_distance_km} km` : "Any distance"}${a.max_price ? ` · Max ${formatINR(a.max_price)}/day` : ""}</div>
              </div>
              <div class="booking-row-right">
                <button class="btn-xs danger" data-del-alert="${escapeHtml(a.id)}">Remove</button>
              </div>
            </div>
          `
          )
          .join("");
        myRentalsContent.querySelectorAll("[data-del-alert]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            await apiFetch(`/api/saved-searches/${encodeURIComponent(btn.dataset.delAlert)}`, {
              method: "DELETE",
            });
            showToast("Search alert removed");
            await renderMyRentalsTab("alerts");
          });
        });
      } else if (tab === "owner") {
        const [itemsRes, bookingsRes] = await Promise.all([
          apiFetch("/api/owner/items"),
          apiFetch("/api/owner/bookings"),
        ]);
        const ownerItems = itemsRes.items || [];
        const ownerBookings = bookingsRes.bookings || [];
        const summary = bookingsRes.summary || {
          total_earnings: 0,
          pending_count: 0,
        };
        const activeCount = ownerItems.filter((i) => i.is_available).length;

        const statsHtml = `
          <div class="owner-stats-grid">
            <div class="owner-stat-card">
              <span class="owner-stat-label">Total Earnings</span>
              <span class="owner-stat-value">${formatINR(summary.total_earnings)}</span>
            </div>
            <div class="owner-stat-card">
              <span class="owner-stat-label">Pending Requests</span>
              <span class="owner-stat-value">${summary.pending_count}</span>
            </div>
            <div class="owner-stat-card">
              <span class="owner-stat-label">Active Listings</span>
              <span class="owner-stat-value">${activeCount} / ${ownerItems.length}</span>
            </div>
          </div>
        `;

        const requestsHtml =
          ownerBookings.length === 0
            ? `<p class="modal-subtitle">No incoming rental requests yet.</p>`
            : ownerBookings
                .map(
                  (b) => `
              <div class="booking-row">
                <div class="booking-row-main">
                  <div class="booking-row-title">${escapeHtml(b.item_title)}</div>
                  <div class="booking-row-meta">Renter: ${escapeHtml(b.renter_name)} · ${escapeHtml(b.start_date)} → ${escapeHtml(b.end_date)}</div>
                  ${b.status === "active" && b.return_otp ? `<span class="otp-pill">Return OTP: ${escapeHtml(b.return_otp)}</span>` : ""}
                </div>
                <div class="booking-row-right">
                  <span class="status-pill ${escapeHtml(b.status)}">${escapeHtml(b.status)}</span>
                  <strong>${formatINR(b.total_price)}</strong>
                  <div class="action-btn-group">
                    <button class="btn-xs" data-view-agreement="${escapeHtml(b.id)}">Agreement</button>
                    ${
                      b.status === "pending"
                        ? `<button class="btn-xs teal" data-owner-booking="approved" data-id="${escapeHtml(b.id)}">Approve</button>
                           <button class="btn-xs danger" data-owner-booking="rejected" data-id="${escapeHtml(b.id)}">Reject</button>`
                        : b.status === "approved"
                        ? `<button class="btn-xs teal" data-verify-pickup="${escapeHtml(b.id)}">Verify Pickup OTP</button>`
                        : b.status === "active"
                        ? `<button class="btn-xs teal" data-owner-verify-return="${escapeHtml(b.id)}">Complete Return</button>`
                        : ""
                    }
                    ${
                      b.payment_status === "captured"
                        ? `<button class="btn-xs" data-refund-deposit="${escapeHtml(b.id)}">Refund Deposit</button>`
                        : ""
                    }
                  </div>
                </div>
              </div>
            `
                )
                .join("");

        const listingsHtml =
          ownerItems.length === 0
            ? `<p class="modal-subtitle">You haven't listed any items yet. Click "+ List an Item" to start earning!</p>`
            : ownerItems
                .map(
                  (it) => `
              <div class="booking-row">
                <div class="booking-row-main">
                  <div class="booking-row-title">${escapeHtml(it.title)}</div>
                  <div class="booking-row-meta">${formatINR(it.pricePerDay)} /day · ${escapeHtml(it.area)}</div>
                </div>
                <div class="booking-row-right">
                  <span class="status-pill ${it.is_available ? "approved" : "paused"}">${it.is_available ? "Live" : "Paused"}</span>
                  <div class="action-btn-group">
                    <button class="btn-xs" data-toggle-item="${escapeHtml(it.id)}" data-next-avail="${!it.is_available}">
                      ${it.is_available ? "Pause" : "Resume"}
                    </button>
                    <button class="btn-xs danger" data-delete-owner-item="${escapeHtml(it.id)}">Delete</button>
                  </div>
                </div>
              </div>
            `
                )
                .join("");

        myRentalsContent.innerHTML = `
          ${statsHtml}
          <div class="owner-section-title">Incoming Booking Requests</div>
          ${requestsHtml}
          <div class="owner-section-title" style="margin-top:14px;">My Listings</div>
          ${listingsHtml}
        `;

        myRentalsContent.querySelectorAll("[data-view-agreement]").forEach((btn) => {
          btn.addEventListener("click", () => openAgreementModal(btn.dataset.viewAgreement));
        });

        myRentalsContent.querySelectorAll("[data-verify-pickup]").forEach((btn) => {
          btn.addEventListener("click", () => {
            openActionModal(
              "Verify Pickup OTP",
              "Enter the renter's 4-digit Pickup OTP & optional handover condition photo.",
              `<form id="pickupOtpForm" class="list-form">
                 <div class="form-group"><label>4-Digit Pickup OTP</label><input type="text" id="actPickOtp" maxlength="6" placeholder="1234" required /></div>
                 <div class="form-group"><label>Handover Condition Notes</label><textarea id="actPickNotes" rows="2" placeholder="Item handed over in mint condition..."></textarea></div>
                 <div class="form-group"><label>Handover Photo (optional)</label><input type="file" id="actPickPhoto" accept="image/jpeg,image/png,image/webp" /></div>
                 <button type="submit" class="btn-primary" style="width:100%;">Verify Pickup &amp; Start Rental</button>
               </form>`,
              (el) => {
                el.querySelector("#pickupOtpForm").addEventListener("submit", async (e) => {
                  e.preventDefault();
                  try {
                    const f = el.querySelector("#actPickPhoto").files[0];
                    const photoUrl = f ? await uploadSingleFile(f) : "";
                    await apiFetch(`/api/bookings/${encodeURIComponent(btn.dataset.verifyPickup)}/verify-pickup`, {
                      method: "POST",
                      body: JSON.stringify({
                        otp: el.querySelector("#actPickOtp").value.trim(),
                        notes: el.querySelector("#actPickNotes").value.trim(),
                        photo_url: photoUrl,
                      }),
                    });
                    actionModalBackdrop.hidden = true;
                    showToast("Pickup OTP verified! Rental is now ACTIVE.");
                    await renderMyRentalsTab("owner");
                  } catch (err) {
                    showToast(err.message);
                  }
                });
              }
            );
          });
        });

        myRentalsContent.querySelectorAll("[data-owner-verify-return]").forEach((btn) => {
          btn.addEventListener("click", () => {
            openActionModal(
              "Complete Return Handover",
              "Enter the 4-digit Return OTP to mark this rental completed.",
              `<form id="ownerRetForm" class="list-form">
                 <div class="form-group"><label>4-Digit Return OTP</label><input type="text" id="actORetOtp" maxlength="6" placeholder="1234" required /></div>
                 <div class="form-group"><label>Return Condition Notes</label><textarea id="actORetNotes" rows="2" placeholder="All accessories returned intact..."></textarea></div>
                 <button type="submit" class="btn-primary" style="width:100%;">Complete Return</button>
               </form>`,
              (el) => {
                el.querySelector("#ownerRetForm").addEventListener("submit", async (e) => {
                  e.preventDefault();
                  try {
                    await apiFetch(`/api/bookings/${encodeURIComponent(btn.dataset.ownerVerifyReturn)}/verify-return`, {
                      method: "POST",
                      body: JSON.stringify({
                        otp: el.querySelector("#actORetOtp").value.trim(),
                        notes: el.querySelector("#actORetNotes").value.trim(),
                      }),
                    });
                    actionModalBackdrop.hidden = true;
                    showToast("Return verified! Rental completed.");
                    await renderMyRentalsTab("owner");
                  } catch (err) {
                    showToast(err.message);
                  }
                });
              }
            );
          });
        });

        myRentalsContent.querySelectorAll("[data-owner-booking]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            try {
              await apiFetch(
                `/api/bookings/${encodeURIComponent(btn.dataset.id)}/status`,
                {
                  method: "PATCH",
                  body: JSON.stringify({ status: btn.dataset.ownerBooking }),
                }
              );
              showToast(`Booking ${btn.dataset.ownerBooking}!`);
              await renderMyRentalsTab("owner");
            } catch (err) {
              showToast(err.message);
            }
          });
        });

        myRentalsContent.querySelectorAll("[data-refund-deposit]").forEach((btn) => {
          btn.addEventListener("click", () => {
            openActionModal(
              "Settle Security Deposit",
              "Enter ₹0 deduction for a full refund, or specify a partial damage claim with reason.",
              `<form id="settleDepForm" class="list-form">
                 <div class="form-group"><label>Damage Deduction Amount (₹)</label><input type="number" id="actDeductAmt" min="0" value="0" required /></div>
                 <div class="form-group"><label>Reason / Proof Note (required if deducting)</label><textarea id="actDeductReason" rows="2" placeholder="Leave blank for full refund..."></textarea></div>
                 <button type="submit" class="btn-primary" style="width:100%;">Settle Deposit</button>
               </form>`,
              (el) => {
                el.querySelector("#settleDepForm").addEventListener("submit", async (e) => {
                  e.preventDefault();
                  try {
                    const res = await apiFetch(
                      `/api/payments/${encodeURIComponent(btn.dataset.refundDeposit)}/refund-deposit`,
                      {
                        method: "POST",
                        body: JSON.stringify({
                          deducted_amount: parseInt(el.querySelector("#actDeductAmt").value, 10) || 0,
                          deduction_reason: el.querySelector("#actDeductReason").value.trim(),
                        }),
                      }
                    );
                    actionModalBackdrop.hidden = true;
                    showToast(`Deposit settled: ${formatINR(res.refunded_amount)} refunded.`);
                    await renderMyRentalsTab("owner");
                  } catch (err) {
                    showToast(err.message);
                  }
                });
              }
            );
          });
        });

        myRentalsContent.querySelectorAll("[data-toggle-item]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            const nextAvail = btn.dataset.nextAvail === "true";
            try {
              await apiFetch(
                `/api/items/${encodeURIComponent(btn.dataset.toggleItem)}`,
                {
                  method: "PATCH",
                  body: JSON.stringify({ is_available: nextAvail }),
                }
              );
              showToast(nextAvail ? "Listing is now live" : "Listing paused");
              await renderMyRentalsTab("owner");
              await loadItems();
            } catch (err) {
              showToast(err.message);
            }
          });
        });

        myRentalsContent.querySelectorAll("[data-delete-owner-item]").forEach((btn) => {
          btn.addEventListener("click", async () => {
            try {
              await apiFetch(
                `/api/items/${encodeURIComponent(btn.dataset.deleteOwnerItem)}`,
                { method: "DELETE" }
              );
              showToast("Listing deleted");
              await renderMyRentalsTab("owner");
              await loadItems();
            } catch (err) {
              showToast(err.message);
            }
          });
        });
      }
    } catch (err) {
      myRentalsContent.innerHTML = `<p class="auth-error">${escapeHtml(err.message)}</p>`;
    }
  }

  // =========================================================================
  // Phase 4: Renter-Owner Chat Controller
  // =========================================================================

  async function refreshUnreadCount() {
    if (!state.user) {
      chatUnreadBadge.hidden = true;
      return;
    }
    try {
      const data = await apiFetch("/api/conversations");
      cachedConversations = data.conversations || [];
      const total = data.total_unread || 0;
      chatUnreadBadge.textContent = String(total);
      chatUnreadBadge.hidden = total === 0;
    } catch {
      // ignore transient errors
    }
  }

  async function loadConversations(selectConvId = null) {
    const data = await apiFetch("/api/conversations");
    cachedConversations = data.conversations || [];
    const total = data.total_unread || 0;
    chatUnreadBadge.textContent = String(total);
    chatUnreadBadge.hidden = total === 0;

    if (selectConvId) {
      activeConvId = selectConvId;
    } else if (!activeConvId && cachedConversations.length > 0) {
      activeConvId = cachedConversations[0].id;
    }

    if (cachedConversations.length === 0) {
      chatThreadList.innerHTML = `<p class="modal-subtitle" style="padding:14px;">No conversations yet.</p>`;
      chatSendForm.hidden = true;
      return;
    }

    chatThreadList.innerHTML = cachedConversations
      .map(
        (c) => `
        <button type="button" class="chat-thread-item ${c.id === activeConvId ? "active" : ""}" data-conv-id="${escapeHtml(c.id)}">
          <div class="chat-thread-top">
            <span class="chat-thread-name">${escapeHtml(c.other_name)}</span>
            ${c.unread_count > 0 ? `<span class="nav-badge">${c.unread_count}</span>` : ""}
          </div>
          <span class="chat-thread-item-title">${escapeHtml(c.item_title)}</span>
          <span class="chat-thread-preview">${escapeHtml(c.last_message || "Start the conversation...")}</span>
        </button>
      `
      )
      .join("");

    chatThreadList.querySelectorAll("[data-conv-id]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        activeConvId = btn.dataset.convId;
        await loadConversations(activeConvId);
        await loadMessages(activeConvId);
      });
    });

    if (activeConvId) {
      await loadMessages(activeConvId);
    }
  }

  async function loadMessages(convId) {
    const conv = cachedConversations.find((c) => c.id === convId);
    if (conv) {
      const blocked = Boolean(conv.is_blocked_by_me);
      chatActiveHeader.innerHTML = `
        <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <div>
            <strong>${escapeHtml(conv.other_name)}</strong>
            <span>${escapeHtml(conv.item_title)} · ${escapeHtml(conv.item_area)}</span>
          </div>
          <button type="button" class="btn-xs ${blocked ? "teal" : "danger"}" id="toggleBlockUserBtn" data-uid="${escapeHtml(conv.other_user_id)}" data-blocked="${blocked}">
            ${blocked ? "Unblock User" : "Block User"}
          </button>
        </div>
      `;
      chatActiveHeader.querySelector("#toggleBlockUserBtn").addEventListener("click", async (e) => {
        const b = e.currentTarget;
        const isBlk = b.dataset.blocked === "true";
        try {
          await apiFetch(`/api/users/${encodeURIComponent(b.dataset.uid)}/block`, {
            method: isBlk ? "DELETE" : "POST",
          });
          showToast(isBlk ? "User unblocked" : "User blocked from messaging you");
          await loadConversations(convId);
        } catch (err) {
          showToast(err.message);
        }
      });
    }
    chatSendForm.hidden = false;

    const data = await apiFetch(`/api/conversations/${encodeURIComponent(convId)}/messages`);
    const msgs = data.messages || [];
    const offers = data.offers || [];

    const offersHtml = offers
      .map((o) => {
        const isOwnerOfOffer = state.user && o.owner_id === state.user.id;
        return `
          <div class="offer-card">
            <div class="offer-card-header">
              <span>Custom Offer: ${formatINR(o.proposed_price_per_day)}/day</span>
              <span class="status-pill ${escapeHtml(o.status)}">${escapeHtml(o.status)}</span>
            </div>
            <div class="offer-card-meta">${escapeHtml(o.start_date)} → ${escapeHtml(o.end_date)}${o.counter_price ? ` · Countered: ${formatINR(o.counter_price)}/day` : ""}</div>
            ${
              isOwnerOfOffer && (o.status === "pending" || o.status === "countered")
                ? `<div class="action-btn-group">
                    <button type="button" class="btn-xs teal" data-offer-act="accept" data-offer-id="${escapeHtml(o.id)}">Accept &amp; Lock Booking</button>
                    <button type="button" class="btn-xs" data-offer-act="counter" data-offer-id="${escapeHtml(o.id)}">Counter</button>
                    <button type="button" class="btn-xs danger" data-offer-act="decline" data-offer-id="${escapeHtml(o.id)}">Decline</button>
                   </div>`
                : ""
            }
          </div>
        `;
      })
      .join("");

    if (msgs.length === 0 && offers.length === 0) {
      chatMessagesList.innerHTML = `<p class="modal-subtitle" style="margin:auto;">Say hello! Ask about pickup time, condition, or make a custom offer.</p>`;
    } else {
      const msgsHtml = msgs
        .map((m) => {
          const isMine = state.user && m.sender_id === state.user.id;
          const timeStr = new Date(m.created_at).toLocaleTimeString([], {
            hour: "2-digit",
            minute: "2-digit",
          });
          return `
            <div class="chat-bubble ${isMine ? "mine" : "theirs"}">
              <div>${escapeHtml(m.body)}</div>
              <span class="chat-bubble-meta">${escapeHtml(isMine ? "You" : m.sender_name)} · ${escapeHtml(timeStr)}</span>
            </div>
          `;
        })
        .join("");
      chatMessagesList.innerHTML = offersHtml + msgsHtml;
      chatMessagesList.querySelectorAll("[data-offer-act]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const act = btn.dataset.offerAct;
          if (act === "counter") {
            openActionModal(
              "Counter Offer",
              "Propose your counter daily rental rate (₹/day).",
              `<form id="counterForm" class="list-form">
                 <div class="form-group"><label>Counter Daily Rate (₹)</label><input type="number" id="actCounterRate" min="50" required /></div>
                 <button type="submit" class="btn-primary" style="width:100%;">Send Counter Offer</button>
               </form>`,
              (el) => {
                el.querySelector("#counterForm").addEventListener("submit", async (e) => {
                  e.preventDefault();
                  try {
                    await apiFetch(`/api/offers/${encodeURIComponent(btn.dataset.offerId)}/respond`, {
                      method: "POST",
                      body: JSON.stringify({
                        action: "counter",
                        counter_price: parseInt(el.querySelector("#actCounterRate").value, 10),
                      }),
                    });
                    actionModalBackdrop.hidden = true;
                    showToast("Counter offer sent!");
                    await loadMessages(convId);
                  } catch (err) {
                    showToast(err.message);
                  }
                });
              }
            );
            return;
          }
          try {
            await apiFetch(`/api/offers/${encodeURIComponent(btn.dataset.offerId)}/respond`, {
              method: "POST",
              body: JSON.stringify({ action: act }),
            });
            showToast(`Offer ${act}ed!`);
            await loadMessages(convId);
          } catch (err) {
            showToast(err.message);
          }
        });
      });
      chatMessagesList.scrollTop = chatMessagesList.scrollHeight;
    }
  }

  async function openChatModal(selectConvId = null) {
    if (!state.user) {
      showToast("Please sign in to view your messages.");
      openAuthModal("login");
      return;
    }
    chatModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
    await loadConversations(selectConvId);

    clearInterval(chatPollTimer);
    chatPollTimer = setInterval(() => {
      const wsHealthy = realtimeWs && realtimeWs.readyState === WebSocket.OPEN;
      if (!wsHealthy && !chatModalBackdrop.hidden && activeConvId) {
        loadMessages(activeConvId).catch(() => {});
      }
    }, 6000);
  }

  // =========================================================================
  // Phases 5 & 6: Reviews, Checkout & Receipt Modals
  // =========================================================================

  function openReviewModal(bookingId, itemTitle) {
    pendingReviewBookingId = bookingId;
    selectedReviewStars = 5;
    reviewModalSubtitle.textContent = `Reviewing: ${itemTitle}`;
    document.getElementById("reviewComment").value = "";
    starPicker.querySelectorAll(".star-btn").forEach((s) => {
      s.classList.toggle("active", Number(s.dataset.star) <= selectedReviewStars);
    });
    reviewModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
  }

  function openCheckoutModal(booking) {
    let method = "upi";
    const grandTotal = booking.total_price + booking.item_deposit;
    receiptModalTitle.textContent = "Complete Checkout";
    receiptModalSubtitle.textContent = `Protected escrow for ${booking.item_title}`;
    receiptModalBody.innerHTML = `
      <div class="receipt-box">
        <div class="receipt-line"><span>Rental &amp; protection fee</span><span>${formatINR(booking.total_price)}</span></div>
        <div class="receipt-line"><span>Refundable security deposit</span><span>${formatINR(booking.item_deposit)}</span></div>
        <div class="receipt-line total"><span>Total Payable Now</span><span>${formatINR(grandTotal)}</span></div>
      </div>
      <label style="font-size:0.82rem;font-weight:700;">Select Payment Method (Test Mode)</label>
      <div class="payment-method-grid" id="payMethodGrid">
        <button type="button" class="pay-method-btn active" data-method="upi">UPI</button>
        <button type="button" class="pay-method-btn" data-method="card">Card</button>
        <button type="button" class="pay-method-btn" data-method="netbanking">NetBanking</button>
      </div>
      <button type="button" class="btn-primary" id="confirmPayBtn" style="width:100%; height:44px;">
        Pay ${formatINR(grandTotal)}
      </button>
      <p class="modal-subtitle" style="margin-top:10px;text-align:center;">
        Protected by <button type="button" class="text-btn" data-policy="cancellation">Cancellation Rules</button> &amp; <button type="button" class="text-btn" data-policy="damage">Deposit Policy</button>.
      </p>
    `;
    receiptModalBody.querySelectorAll("[data-policy]").forEach((b) => {
      b.addEventListener("click", () => openPolicyModal(b.dataset.policy));
    });

    receiptModalBody.querySelectorAll(".pay-method-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        method = btn.dataset.method;
        receiptModalBody.querySelectorAll(".pay-method-btn").forEach((b) =>
          b.classList.toggle("active", b === btn)
        );
      });
    });

    const payBtn = document.getElementById("confirmPayBtn");
    const payIdemKey = `pay-${booking.id}-${Date.now()}`;
    payBtn.addEventListener("click", async () => {
      payBtn.disabled = true;
      try {
        await apiFetch("/api/payments/checkout", {
          method: "POST",
          headers: { "Idempotency-Key": payIdemKey },
          body: JSON.stringify({ booking_id: booking.id, payment_method: method }),
        });
        showToast("Payment captured! Generating receipt...");
        await openReceiptModal(booking.id);
        await renderMyRentalsTab("bookings");
      } catch (err) {
        showToast(err.message);
        payBtn.disabled = false;
      }
    });

    receiptModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
  }

  async function openAgreementModal(bookingId) {
    receiptModalTitle.textContent = "Digital Rental Agreement";
    receiptModalSubtitle.textContent = "RentLoop Verified Handover Contract";
    receiptModalBody.innerHTML = `<p class="modal-subtitle">Loading agreement...</p>`;
    receiptModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
    try {
      const data = await apiFetch(`/api/bookings/${encodeURIComponent(bookingId)}/agreement`);
      const a = data.agreement;
      receiptModalBody.innerHTML = `
        <div class="receipt-box">
          <div class="receipt-line"><span>Agreement No.</span><strong>${escapeHtml(a.agreement_no)}</strong></div>
          <div class="receipt-line"><span>Item</span><strong>${escapeHtml(a.item_title)}</strong></div>
          <div class="receipt-line"><span>Owner / Renter</span><span>${escapeHtml(a.owner_name)} / ${escapeHtml(a.renter_name)}</span></div>
          <div class="receipt-line"><span>Rental Period</span><span>${escapeHtml(a.start_date)} → ${escapeHtml(a.end_date)}</span></div>
          <div class="receipt-line"><span>Agreed Rate / Total</span><span>${formatINR(a.daily_rate)}/day · ${formatINR(a.total_rental)}</span></div>
          <div class="receipt-line"><span>Security Deposit</span><span>${formatINR(a.security_deposit)}</span></div>
          <div class="receipt-line"><span>Pickup Verified</span><span>${escapeHtml(a.pickup_verified_at || "Pending OTP")}</span></div>
          <div class="receipt-line"><span>Return Verified</span><span>${escapeHtml(a.return_verified_at || "Pending OTP")}</span></div>
        </div>
        <div style="font-size:0.78rem;color:var(--text-secondary);line-height:1.5;margin-bottom:12px;">
          ${(a.clauses || []).map((c) => `<p style="margin:4px 0;">${escapeHtml(c)}</p>`).join("")}
        </div>
        <button type="button" class="btn-secondary" id="printAgreementBtn" style="width:100%;">Print / Save Agreement PDF</button>
      `;
      document.getElementById("printAgreementBtn").addEventListener("click", () => window.print());
    } catch (err) {
      receiptModalBody.innerHTML = `<p class="auth-error">${escapeHtml(err.message)}</p>`;
    }
  }

  async function openReceiptModal(bookingId) {
    receiptModalTitle.textContent = "Rental Receipt";
    receiptModalSubtitle.textContent = "RentLoop Official Invoice";
    receiptModalBody.innerHTML = `<p class="modal-subtitle">Loading receipt...</p>`;
    receiptModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";

    try {
      const data = await apiFetch(`/api/bookings/${encodeURIComponent(bookingId)}/receipt`);
      const r = data.receipt;
      receiptModalBody.innerHTML = `
        <div class="receipt-box">
          <div class="receipt-line"><span>Reference</span><strong>${escapeHtml(r.provider_ref || "Unpaid")}</strong></div>
          <div class="receipt-line"><span>Item</span><strong>${escapeHtml(r.item_title)}</strong></div>
          <div class="receipt-line"><span>Dates</span><span>${escapeHtml(r.start_date)} → ${escapeHtml(r.end_date)}</span></div>
          <div class="receipt-line"><span>Owner / Renter</span><span>${escapeHtml(r.owner_name)} / ${escapeHtml(r.renter_name)}</span></div>
          <div class="receipt-line"><span>Rental Fee</span><span>${formatINR(r.rental_amount ?? r.total_price)}</span></div>
          <div class="receipt-line"><span>Service Fee (8%)</span><span>${formatINR(r.service_fee ?? 0)}</span></div>
          <div class="receipt-line"><span>Security Deposit</span><span>${formatINR(r.deposit_amount ?? r.item_deposit)}</span></div>
          <div class="receipt-line"><span>Payment Status</span><span class="status-pill approved">${escapeHtml(r.payment_status || "unpaid")}</span></div>
          <div class="receipt-line total"><span>Total Charged</span><span>${formatINR(r.total_charged ?? r.total_price)}</span></div>
        </div>
        <button type="button" class="btn-secondary" id="printReceiptBtn" style="width:100%;">Print / Save as PDF</button>
      `;
      document.getElementById("printReceiptBtn").addEventListener("click", () => window.print());
    } catch (err) {
      receiptModalBody.innerHTML = `<p class="auth-error">${escapeHtml(err.message)}</p>`;
    }
  }

  // =========================================================================
  // Custom Map Pinpoint Helpers (Item Listing & User Location)
  // =========================================================================

  async function reverseGeocodeArea(lat, lng) {
    try {
      const res = await fetch(
        `https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat=${encodeURIComponent(lat)}&lon=${encodeURIComponent(lng)}`
      );
      if (!res.ok) return null;
      const data = await res.json();
      const addr = data.address || {};
      return (
        addr.suburb ||
        addr.neighbourhood ||
        addr.city_district ||
        addr.town ||
        addr.city ||
        null
      );
    } catch {
      return null;
    }
  }

  async function initItemLocationPicker() {
    try {
      await ensureLeafletLoaded();
    } catch {
      return;
    }
    if (!itemPickerMap) {
      itemPickerMap = L.map("itemLocationMap").setView([itemPinPos.lat, itemPinPos.lng], 12);
      L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        attribution: "&copy; OpenStreetMap",
      }).addTo(itemPickerMap);
      itemPickerMarker = L.marker([itemPinPos.lat, itemPinPos.lng], { draggable: true }).addTo(
        itemPickerMap
      );

      const updateItemPin = async (lat, lng) => {
        itemPinPos = { lat: Number(lat.toFixed(6)), lng: Number(lng.toFixed(6)) };
        itemPickerMarker.setLatLng([itemPinPos.lat, itemPinPos.lng]);
        itemPinCoords.textContent = `${itemPinPos.lat}, ${itemPinPos.lng}`;
        const areaInput = document.getElementById("newItemArea");
        const detected = await reverseGeocodeArea(itemPinPos.lat, itemPinPos.lng);
        if (detected) {
          itemPinCoords.textContent = `${detected} (${itemPinPos.lat}, ${itemPinPos.lng})`;
          if (!areaInput.value.trim()) areaInput.value = detected;
        }
      };

      itemPickerMap.on("click", (e) => updateItemPin(e.latlng.lat, e.latlng.lng));
      itemPickerMarker.on("dragend", () => {
        const pos = itemPickerMarker.getLatLng();
        updateItemPin(pos.lat, pos.lng);
      });
    }
    setTimeout(() => itemPickerMap.invalidateSize(), 120);
  }

  async function openUserPinModal() {
    const startPos = state.userPin || { lat: 12.9716, lng: 77.5946, label: "Bengaluru, IN" };
    tempUserPinPos = { ...startPos };
    userPinCoords.textContent = `${tempUserPinPos.label || "Pinned"} (${tempUserPinPos.lat.toFixed(4)}, ${tempUserPinPos.lng.toFixed(4)})`;
    pinLocationModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";

    try {
      await ensureLeafletLoaded();
    } catch {
      return;
    }
    if (!userPickerMap) {
      userPickerMap = L.map("userLocationMap").setView([tempUserPinPos.lat, tempUserPinPos.lng], 12);
      L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        attribution: "&copy; OpenStreetMap",
      }).addTo(userPickerMap);
      userPickerMarker = L.marker([tempUserPinPos.lat, tempUserPinPos.lng], {
        draggable: true,
      }).addTo(userPickerMap);

      const updateTempPin = async (lat, lng) => {
        tempUserPinPos.lat = Number(lat.toFixed(6));
        tempUserPinPos.lng = Number(lng.toFixed(6));
        userPickerMarker.setLatLng([tempUserPinPos.lat, tempUserPinPos.lng]);
        userPinCoords.textContent = `${tempUserPinPos.lat}, ${tempUserPinPos.lng}`;
        const detected = await reverseGeocodeArea(tempUserPinPos.lat, tempUserPinPos.lng);
        tempUserPinPos.label = detected || "Pinned Location";
        userPinCoords.textContent = `${tempUserPinPos.label} (${tempUserPinPos.lat}, ${tempUserPinPos.lng})`;
      };

      userPickerMap.on("click", (e) => updateTempPin(e.latlng.lat, e.latlng.lng));
      userPickerMarker.on("dragend", () => {
        const pos = userPickerMarker.getLatLng();
        updateTempPin(pos.lat, pos.lng);
      });
    } else {
      userPickerMap.setView([tempUserPinPos.lat, tempUserPinPos.lng], 12);
      userPickerMarker.setLatLng([tempUserPinPos.lat, tempUserPinPos.lng]);
    }
    setTimeout(() => userPickerMap.invalidateSize(), 120);
  }

  function locateViaGps(onSuccess) {
    if (!navigator.geolocation) {
      showToast("Geolocation is not supported by your browser.");
      return;
    }
    showToast("Detecting your GPS location...");
    navigator.geolocation.getCurrentPosition(
      (pos) => onSuccess(pos.coords.latitude, pos.coords.longitude),
      () => showToast("Location access denied. Click on the map to drop a pin manually."),
      { enableHighAccuracy: true, timeout: 8000 }
    );
  }

  // =========================================================================
  // Profile, Public Owner, Report & Admin Dashboard Controllers
  // =========================================================================

  function openProfileModal() {
    if (!state.user) return;
    document.getElementById("profName").value = state.user.name || "";
    document.getElementById("profCity").value = state.user.city || "";
    profileStatusSubtitle.textContent = `Role: ${state.user.role || "user"} · KYC: ${state.user.kyc_status || "none"} · Verified Owner: ${state.user.is_verified ? "Yes" : "No"}`;
    profileModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
  }

  async function openOwnerProfileModal(ownerId) {
    ownerProfileTitle.textContent = "Loading...";
    ownerProfileMeta.textContent = "";
    ownerProfileBody.innerHTML = `<p class="modal-subtitle">Loading owner profile...</p>`;
    ownerProfileBackdrop.hidden = false;
    document.body.style.overflow = "hidden";

    try {
      const data = await apiFetch(`/api/users/${encodeURIComponent(ownerId)}/public`);
      const o = data.owner;
      ownerProfileTitle.textContent = o.name + (o.is_verified ? " ✓" : "");
      ownerProfileMeta.textContent = `${o.city} · Member since ${o.member_since}` + (o.avg_rating ? ` · ★ ${o.avg_rating} (${o.review_count} reviews)` : "");
      const list = data.items || [];
      if (list.length === 0) {
        ownerProfileBody.innerHTML = `<p class="modal-subtitle">No active listings right now.</p>`;
        return;
      }
      ownerProfileBody.innerHTML = list
        .map(
          (it) => `
          <div class="booking-row">
            <div class="booking-row-main">
              <div class="booking-row-title">${escapeHtml(it.title)}</div>
              <div class="booking-row-meta">${escapeHtml(it.area)} · ${escapeHtml(it.category)} · ★ ${Number(it.rating).toFixed(1)}</div>
            </div>
            <div class="booking-row-right">
              <strong>${formatINR(it.price_per_day)} /day</strong>
            </div>
          </div>
        `
        )
        .join("");
    } catch (err) {
      ownerProfileBody.innerHTML = `<p class="auth-error">${escapeHtml(err.message)}</p>`;
    }
  }

  async function openAdminDashboard() {
    adminModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
    adminModalBody.innerHTML = `<p class="modal-subtitle">Loading admin overview...</p>`;
    try {
      cachedAdminData = await apiFetch("/api/admin/overview");
      renderAdminTab(activeAdminTab);
    } catch (err) {
      adminModalBody.innerHTML = `<p class="auth-error">${escapeHtml(err.message)}</p>`;
    }
  }

  function renderAdminTab(tab) {
    activeAdminTab = tab;
    document.querySelectorAll("[data-admin-tab]").forEach((b) =>
      b.classList.toggle("active", b.dataset.adminTab === tab)
    );
    if (!cachedAdminData) return;

    if (tab === "kyc") {
      const list = cachedAdminData.kyc_requests || [];
      adminModalBody.innerHTML = list.length === 0
        ? `<p class="modal-subtitle">No pending KYC verification requests.</p>`
        : list.map((u) => `
          <div class="booking-row">
            <div class="booking-row-main">
              <div class="booking-row-title">${escapeHtml(u.name)} (${escapeHtml(u.email)})</div>
              <div class="booking-row-meta">${escapeHtml(u.kyc_note || "No note")}</div>
            </div>
            <div class="action-btn-group">
              <button class="btn-xs teal" data-admin-kyc="verified" data-uid="${escapeHtml(u.id)}">Approve</button>
              <button class="btn-xs danger" data-admin-kyc="rejected" data-uid="${escapeHtml(u.id)}">Reject</button>
            </div>
          </div>`).join("");
      adminModalBody.querySelectorAll("[data-admin-kyc]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await apiFetch(`/api/admin/kyc/${encodeURIComponent(btn.dataset.uid)}`, {
            method: "POST",
            body: JSON.stringify({ decision: btn.dataset.adminKyc }),
          });
          showToast(`KYC ${btn.dataset.adminKyc}`);
          await openAdminDashboard();
        });
      });
    } else if (tab === "reports") {
      const list = cachedAdminData.open_reports || [];
      adminModalBody.innerHTML = list.length === 0
        ? `<p class="modal-subtitle">No open moderation reports.</p>`
        : list.map((r) => `
          <div class="booking-row">
            <div class="booking-row-main">
              <div class="booking-row-title">[${escapeHtml(r.reason)}] ${escapeHtml(r.target_type)}: ${escapeHtml(r.target_id)}</div>
              <div class="booking-row-meta">By ${escapeHtml(r.reporter_name)} · ${escapeHtml(r.details)}</div>
            </div>
            <div class="action-btn-group">
              ${r.target_type === "listing" ? `<button class="btn-xs danger" data-admin-delist="${escapeHtml(r.target_id)}">Delist Item</button>` : ""}
            </div>
          </div>`).join("");
      adminModalBody.querySelectorAll("[data-admin-delist]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await apiFetch(`/api/admin/items/${encodeURIComponent(btn.dataset.adminDelist)}/delist`, { method: "POST" });
          showToast("Listing delisted");
          await openAdminDashboard();
          await loadItems();
        });
      });
    } else if (tab === "disputes") {
      const list = cachedAdminData.open_disputes || [];
      adminModalBody.innerHTML = list.length === 0
        ? `<p class="modal-subtitle">No open deposit disputes.</p>`
        : list.map((d) => `
          <div class="booking-row">
            <div class="booking-row-main">
              <div class="booking-row-title">${escapeHtml(d.item_title)} · Deposit ${formatINR(d.deposit_amount)}</div>
              <div class="booking-row-meta">Renter: ${escapeHtml(d.renter_name)} · Reason: ${escapeHtml(d.dispute_reason)}</div>
            </div>
            <div class="action-btn-group">
              <button class="btn-xs teal" data-admin-settle="${escapeHtml(d.booking_id)}" data-deduct="0">Full Refund</button>
            </div>
          </div>`).join("");
      adminModalBody.querySelectorAll("[data-admin-settle]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await apiFetch(`/api/admin/disputes/${encodeURIComponent(btn.dataset.adminSettle)}/settle`, {
            method: "POST",
            body: JSON.stringify({ deducted_amount: Number(btn.dataset.deduct), resolution_note: "Resolved by admin" }),
          });
          showToast("Dispute settled");
          await openAdminDashboard();
        });
      });
    } else if (tab === "users") {
      const list = cachedAdminData.users || [];
      adminModalBody.innerHTML = list.map((u) => `
        <div class="booking-row">
          <div class="booking-row-main">
            <div class="booking-row-title">${escapeHtml(u.name)} (${escapeHtml(u.role)})</div>
            <div class="booking-row-meta">${escapeHtml(u.email)} · ${u.is_active ? "Active" : "Suspended"}</div>
          </div>
          <div class="action-btn-group">
            ${u.role !== "admin" ? `<button class="btn-xs ${u.is_active ? "danger" : "teal"}" data-admin-user="${escapeHtml(u.id)}" data-next-active="${!u.is_active}">${u.is_active ? "Suspend" : "Reactivate"}</button>` : ""}
          </div>
        </div>`).join("");
      adminModalBody.querySelectorAll("[data-admin-user]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          await apiFetch(`/api/admin/users/${encodeURIComponent(btn.dataset.adminUser)}/status`, {
            method: "POST",
            body: JSON.stringify({ is_active: btn.dataset.nextActive === "true" }),
          });
          showToast("User status updated");
          await openAdminDashboard();
        });
      });
    } else if (tab === "audit") {
      const list = cachedAdminData.audit_logs || [];
      adminModalBody.innerHTML = list.map((a) => `
        <div class="booking-row">
          <div class="booking-row-main">
            <div class="booking-row-title">${escapeHtml(a.action)} (${escapeHtml(a.outcome)})</div>
            <div class="booking-row-meta">${escapeHtml(a.resource_type)} ${escapeHtml(a.resource_id || "")} · ${escapeHtml(a.detail || "")}</div>
          </div>
          <div class="booking-row-right"><span class="booking-row-meta">${escapeHtml((a.created_at || "").slice(0, 19))}</span></div>
        </div>`).join("");
    }
  }

  function closeModals() {
    itemModalBackdrop.hidden = true;
    listModalBackdrop.hidden = true;
    authModalBackdrop.hidden = true;
    myRentalsModalBackdrop.hidden = true;
    chatModalBackdrop.hidden = true;
    reviewModalBackdrop.hidden = true;
    receiptModalBackdrop.hidden = true;
    pinLocationModalBackdrop.hidden = true;
    profileModalBackdrop.hidden = true;
    ownerProfileBackdrop.hidden = true;
    reportModalBackdrop.hidden = true;
    adminModalBackdrop.hidden = true;
    actionModalBackdrop.hidden = true;
    clearInterval(chatPollTimer);
    document.body.style.overflow = "";
  }

  // =========================================================================
  // Event Listeners
  // =========================================================================

  document.getElementById("brandHome").addEventListener("click", (e) => {
    e.preventDefault();
    state.category = "all";
    document.querySelectorAll(".category-tab").forEach((t) => {
      t.classList.toggle("active", t.dataset.category === "all");
    });
    loadItems();
  });

  document.getElementById("categoryList").addEventListener("click", (e) => {
    const tab = e.target.closest(".category-tab");
    if (!tab) return;
    state.category = tab.dataset.category;
    document.querySelectorAll(".category-tab").forEach((t) => t.classList.remove("active"));
    tab.classList.add("active");
    loadItems();
  });

  document.querySelectorAll("[data-duration]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("[data-duration]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.duration = btn.dataset.duration;
      renderListings();
      if (state.viewMode === "map") renderMap();
    });
  });

  verifiedCheckbox.addEventListener("change", (e) => {
    state.verifiedOnly = e.target.checked;
    loadItems();
  });

  let searchTimer = null;
  searchInput.addEventListener("input", (e) => {
    state.searchQuery = e.target.value;
    searchClearBtn.hidden = state.searchQuery.length === 0;
    clearTimeout(searchTimer);
    searchTimer = setTimeout(loadItems, 200);
  });

  searchClearBtn.addEventListener("click", () => {
    searchInput.value = "";
    state.searchQuery = "";
    searchClearBtn.hidden = true;
    searchInput.focus();
    loadItems();
  });

  searchSubmitBtn.addEventListener("click", () => {
    state.searchQuery = searchInput.value;
    loadItems();
  });

  // Dropdowns
  locationBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const isOpen = locationMenu.classList.contains("open");
    closeAllDropdowns();
    if (!isOpen) {
      locationMenu.classList.add("open");
      locationBtn.setAttribute("aria-expanded", "true");
    }
  });

  locationMenu.addEventListener("click", (e) => {
    if (e.target.closest("#openPinLocationBtn")) {
      closeAllDropdowns();
      openUserPinModal();
      return;
    }
    const item = e.target.closest(".dropdown-item");
    if (!item || !item.dataset.location) return;
    state.userPin = null;
    localStorage.removeItem("rentloop_user_pin");
    state.location = item.dataset.location;
    selectedLocation.textContent = state.location;
    locationMenu.querySelectorAll(".dropdown-item").forEach((d) => d.classList.remove("active"));
    item.classList.add("active");
    closeAllDropdowns();
    loadItems();
  });

  // Pinpoint Location Modal Listeners
  closePinLocationModal.addEventListener("click", closeModals);

  useUserGpsBtn.addEventListener("click", () => {
    locateViaGps(async (lat, lng) => {
      tempUserPinPos.lat = Number(lat.toFixed(6));
      tempUserPinPos.lng = Number(lng.toFixed(6));
      if (userPickerMap && userPickerMarker) {
        userPickerMap.setView([tempUserPinPos.lat, tempUserPinPos.lng], 14);
        userPickerMarker.setLatLng([tempUserPinPos.lat, tempUserPinPos.lng]);
      }
      const detected = await reverseGeocodeArea(tempUserPinPos.lat, tempUserPinPos.lng);
      tempUserPinPos.label = detected || "My GPS Location";
      userPinCoords.textContent = `${tempUserPinPos.label} (${tempUserPinPos.lat}, ${tempUserPinPos.lng})`;
    });
  });

  saveUserPinBtn.addEventListener("click", () => {
    state.userPin = { ...tempUserPinPos };
    state.location = "All Locations";
    localStorage.setItem("rentloop_user_pin", JSON.stringify(state.userPin));
    selectedLocation.textContent = state.userPin.label || "Pinned Location";
    closeModals();
    showToast(`Location set to ${selectedLocation.textContent}`);
    loadItems();
  });

  clearUserPinBtn.addEventListener("click", () => {
    state.userPin = null;
    localStorage.removeItem("rentloop_user_pin");
    state.location = "Bengaluru, IN";
    selectedLocation.textContent = "Bengaluru, IN";
    closeModals();
    showToast("Location reset to Bengaluru, IN");
    loadItems();
  });

  useItemGpsBtn.addEventListener("click", () => {
    locateViaGps(async (lat, lng) => {
      itemPinPos = { lat: Number(lat.toFixed(6)), lng: Number(lng.toFixed(6)) };
      if (itemPickerMap && itemPickerMarker) {
        itemPickerMap.setView([itemPinPos.lat, itemPinPos.lng], 14);
        itemPickerMarker.setLatLng([itemPinPos.lat, itemPinPos.lng]);
      }
      const detected = await reverseGeocodeArea(itemPinPos.lat, itemPinPos.lng);
      itemPinCoords.textContent = detected
        ? `${detected} (${itemPinPos.lat}, ${itemPinPos.lng})`
        : `${itemPinPos.lat}, ${itemPinPos.lng}`;
      const areaInput = document.getElementById("newItemArea");
      if (detected && !areaInput.value.trim()) areaInput.value = detected;
    });
  });

  priceBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const isOpen = priceMenu.classList.contains("open");
    closeAllDropdowns();
    if (!isOpen) {
      priceMenu.classList.add("open");
      priceBtn.setAttribute("aria-expanded", "true");
    }
  });

  priceMenu.addEventListener("click", (e) => {
    const item = e.target.closest(".dropdown-item");
    if (!item) return;
    state.priceRange = item.dataset.price;
    selectedPriceLabel.textContent = item.textContent;
    priceMenu.querySelectorAll(".dropdown-item").forEach((d) => d.classList.remove("active"));
    item.classList.add("active");
    closeAllDropdowns();
    loadItems();
  });

  notifBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const isOpen = notifMenu.classList.contains("open");
    closeAllDropdowns();
    if (!isOpen) {
      notifMenu.classList.add("open");
      notifBtn.setAttribute("aria-expanded", "true");
    }
  });

  markReadBtn.addEventListener("click", async () => {
    try {
      if (state.user) await apiFetch("/api/notifications/read-all", { method: "POST" });
      await loadNotifications();
      showToast("All notifications marked as read");
    } catch (err) {
      showToast(err.message);
    }
  });

  openProfileBtn.addEventListener("click", () => {
    closeAllDropdowns();
    openProfileModal();
  });
  closeProfileModal.addEventListener("click", closeModals);
  closeOwnerProfileModal.addEventListener("click", closeModals);
  closeReportModal.addEventListener("click", closeModals);
  closeAdminModal.addEventListener("click", closeModals);

  if (openAdminBtn) {
    openAdminBtn.addEventListener("click", () => {
      closeAllDropdowns();
      openAdminDashboard();
    });
  }

  document.querySelectorAll("[data-admin-tab]").forEach((btn) => {
    btn.addEventListener("click", () => renderAdminTab(btn.dataset.adminTab));
  });

  profileUpdateForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await apiFetch("/api/profile", {
        method: "PATCH",
        body: JSON.stringify({
          name: document.getElementById("profName").value.trim(),
          city: document.getElementById("profCity").value.trim(),
        }),
      });
      if (res.user) state.user = { ...state.user, ...res.user };
      updateAuthUI();
      showToast("Profile updated!");
    } catch (err) {
      showToast(err.message);
    }
  });

  kycRequestForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/profile/kyc-request", {
        method: "POST",
        body: JSON.stringify({ note: document.getElementById("kycNoteInput").value.trim() }),
      });
      state.user.kyc_status = "pending";
      kycRequestForm.reset();
      showToast("KYC verification request submitted for admin review!");
    } catch (err) {
      showToast(err.message);
    }
  });

  changePwForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/profile/change-password", {
        method: "POST",
        body: JSON.stringify({
          current_password: document.getElementById("currPwInput").value,
          new_password: document.getElementById("newPwInput").value,
        }),
      });
      changePwForm.reset();
      showToast("Password updated and old sessions revoked!");
    } catch (err) {
      showToast(err.message);
    }
  });

  logoutAllBtn.addEventListener("click", async () => {
    try {
      await apiFetch("/api/auth/logout-all", { method: "POST" });
      state.user = null;
      closeModals();
      updateAuthUI();
      showToast("Signed out of all devices");
    } catch (err) {
      showToast(err.message);
    }
  });

  showResetFlowBtn.addEventListener("click", () => {
    loginForm.hidden = true;
    registerForm.hidden = true;
    resetPwForm.hidden = false;
  });

  requestResetTokenBtn.addEventListener("click", async () => {
    const email = document.getElementById("resetEmail").value.trim();
    if (!email) return showToast("Enter your email first.");
    try {
      const res = await apiFetch("/api/auth/forgot-password", {
        method: "POST",
        body: JSON.stringify({ email }),
      });
      if (res.dev_reset_token) {
        devResetHint.hidden = false;
        devResetHint.textContent = `Dev reset token: ${res.dev_reset_token}`;
        document.getElementById("resetTokenInput").value = res.dev_reset_token;
      }
      showToast(res.message);
    } catch (err) {
      showToast(err.message);
    }
  });

  resetPwForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/auth/reset-password", {
        method: "POST",
        body: JSON.stringify({
          token: document.getElementById("resetTokenInput").value.trim(),
          new_password: document.getElementById("resetNewPassword").value,
        }),
      });
      resetPwForm.reset();
      resetPwForm.hidden = true;
      switchAuthTab("login");
      showToast("Password reset! You can now sign in.");
    } catch (err) {
      showToast(err.message);
    }
  });

  reportForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!pendingReportTarget) return;
    try {
      await apiFetch("/api/reports", {
        method: "POST",
        body: JSON.stringify({
          target_type: pendingReportTarget.type,
          target_id: pendingReportTarget.id,
          reason: document.getElementById("reportReason").value,
          details: document.getElementById("reportDetails").value.trim(),
        }),
      });
      reportForm.reset();
      closeModals();
      showToast("Report submitted to moderation team.");
    } catch (err) {
      showToast(err.message);
    }
  });

  avatarBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const isOpen = userMenu.classList.contains("open");
    closeAllDropdowns();
    if (!isOpen) {
      userMenu.classList.add("open");
      avatarBtn.setAttribute("aria-expanded", "true");
    }
  });

  logoutBtn.addEventListener("click", async () => {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // proceed with client cleanup even if token already expired
    }
    localStorage.removeItem(TOKEN_KEY);
    state.user = null;
    closeAllDropdowns();
    updateAuthUI();
    renderListings();
    showToast("Signed out and session revoked");
  });

  document.addEventListener("click", () => closeAllDropdowns());

  // Auth Modal Listeners
  authNavBtn.addEventListener("click", () => openAuthModal("login"));
  closeAuthModal.addEventListener("click", closeModals);

  document.querySelectorAll("[data-auth-tab]").forEach((btn) => {
    btn.addEventListener("click", () => switchAuthTab(btn.dataset.authTab));
  });

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    authErrorMsg.hidden = true;
    try {
      const data = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({
          email: document.getElementById("loginEmail").value.trim(),
          password: document.getElementById("loginPassword").value,
        }),
      });
      state.user = data.user;
      const wl = await apiFetch("/api/wishlist");
      state.wishlist = new Set(wl.item_ids || []);
      updateAuthUI();
      updateWishlistBadge();
      refreshUnreadCount();
      closeModals();
      renderListings();
      showToast(`Welcome back, ${data.user.name}!`);
    } catch (err) {
      authErrorMsg.textContent = err.message;
      authErrorMsg.hidden = false;
    }
  });

  registerForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    authErrorMsg.hidden = true;
    try {
      const data = await apiFetch("/api/auth/register", {
        method: "POST",
        body: JSON.stringify({
          name: document.getElementById("regName").value.trim(),
          email: document.getElementById("regEmail").value.trim(),
          password: document.getElementById("regPassword").value,
          city: document.getElementById("regCity").value,
        }),
      });
      state.user = data.user;
      updateAuthUI();
      closeModals();
      renderListings();
      showToast(`Account created! Welcome, ${data.user.name}`);
    } catch (err) {
      authErrorMsg.textContent = err.message;
      authErrorMsg.hidden = false;
    }
  });

  // My Rentals Modal
  myRentalsBtn.addEventListener("click", openMyRentalsModal);
  closeMyRentalsModal.addEventListener("click", closeModals);
  document.querySelectorAll("[data-rentals-tab]").forEach((btn) => {
    btn.addEventListener("click", () => renderMyRentalsTab(btn.dataset.rentalsTab));
  });

  // Reset Filters
  document.getElementById("resetFiltersBtn").addEventListener("click", () => {
    state.category = "all";
    state.priceRange = "any";
    state.verifiedOnly = false;
    state.searchQuery = "";
    state.location = "All Locations";

    searchInput.value = "";
    searchClearBtn.hidden = true;
    verifiedCheckbox.checked = false;
    selectedPriceLabel.textContent = "Price: Any";
    selectedLocation.textContent = "All Locations";

    document.querySelectorAll(".category-tab").forEach((t) => {
      t.classList.toggle("active", t.dataset.category === "all");
    });

    loadItems();
  });

  // List an Item Modal
  listItemBtn.addEventListener("click", () => {
    if (!state.user) {
      showToast("Please sign in to list an item on RentLoop.");
      openAuthModal("login");
      return;
    }
    listModalBackdrop.hidden = false;
    document.body.style.overflow = "hidden";
    initItemLocationPicker();
  });

  closeListModal.addEventListener("click", closeModals);
  cancelListBtn.addEventListener("click", closeModals);
  closeItemModal.addEventListener("click", closeModals);

  // Messages Modal Listeners
  messagesBtn.addEventListener("click", () => openChatModal());
  closeChatModal.addEventListener("click", closeModals);

  chatSendForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!activeConvId) return;
    const body = chatMessageInput.value.trim();
    if (!body) return;
    try {
      await apiFetch(`/api/conversations/${encodeURIComponent(activeConvId)}/messages`, {
        method: "POST",
        body: JSON.stringify({ body }),
      });
      chatMessageInput.value = "";
      await loadMessages(activeConvId);
      await loadConversations(activeConvId);
    } catch (err) {
      showToast(err.message);
    }
  });

  // Radius Filter, Save Search Alert, & Make Offer Listeners
  radiusBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const isOpen = radiusMenu.classList.contains("open");
    closeAllDropdowns();
    if (!isOpen) {
      radiusMenu.classList.add("open");
      radiusBtn.setAttribute("aria-expanded", "true");
    }
  });

  radiusMenu.addEventListener("click", (e) => {
    const item = e.target.closest(".dropdown-item");
    if (!item) return;
    state.maxDistanceKm = item.dataset.radius;
    selectedRadiusLabel.textContent = item.textContent;
    radiusMenu.querySelectorAll(".dropdown-item").forEach((d) => d.classList.remove("active"));
    item.classList.add("active");
    closeAllDropdowns();
    loadItems();
  });

  saveSearchBtn.addEventListener("click", async () => {
    if (!state.user) {
      showToast("Please sign in to save search alerts.");
      openAuthModal("login");
      return;
    }
    try {
      await apiFetch("/api/saved-searches", {
        method: "POST",
        body: JSON.stringify({
          query: state.searchQuery,
          category: state.category,
          max_distance_km: state.maxDistanceKm !== "any" ? Number(state.maxDistanceKm) : null,
        }),
      });
      showToast("Search alert saved! You'll be notified when matching items are listed.");
    } catch (err) {
      showToast(err.message);
    }
  });

  makeOfferBtn.addEventListener("click", () => {
    if (!activeConvId) return;
    openActionModal(
      "Make a Custom Offer",
      "Propose your preferred daily rate and rental dates to the owner.",
      `<form id="makeOfferForm" class="list-form">
         <div class="form-group"><label>Proposed Daily Rate (₹)</label><input type="number" id="actOfferRate" min="50" placeholder="850" required /></div>
         <div class="form-row">
           <div class="form-group"><label>Start Date</label><input type="date" id="actOfferStart" min="${getTodayISO(0)}" value="${getTodayISO(2)}" required /></div>
           <div class="form-group"><label>End Date</label><input type="date" id="actOfferEnd" min="${getTodayISO(1)}" value="${getTodayISO(4)}" required /></div>
         </div>
         <button type="submit" class="btn-primary" style="width:100%;">Send Offer</button>
       </form>`,
      (el) => {
        el.querySelector("#makeOfferForm").addEventListener("submit", async (e) => {
          e.preventDefault();
          try {
            const rate = parseInt(el.querySelector("#actOfferRate").value, 10);
            await apiFetch(`/api/conversations/${encodeURIComponent(activeConvId)}/offers`, {
              method: "POST",
              body: JSON.stringify({
                proposed_price_per_day: rate,
                start_date: el.querySelector("#actOfferStart").value,
                end_date: el.querySelector("#actOfferEnd").value,
              }),
            });
            actionModalBackdrop.hidden = true;
            showToast(`Offer of ${formatINR(rate)}/day sent to owner!`);
            await loadMessages(activeConvId);
          } catch (err) {
            showToast(err.message);
          }
        });
      }
    );
  });

  // Policy Footer Links, Email Verification & Action Modal Close
  closeActionModal.addEventListener("click", () => {
    actionModalBackdrop.hidden = true;
    if (myRentalsModalBackdrop.hidden && chatModalBackdrop.hidden && itemModalBackdrop.hidden) {
      document.body.style.overflow = "";
    }
  });

  document.querySelectorAll("[data-policy]").forEach((btn) => {
    btn.addEventListener("click", () => openPolicyModal(btn.dataset.policy));
  });

  sendEmailVerifyBtn.addEventListener("click", async () => {
    try {
      const res = await apiFetch("/api/auth/resend-verification", { method: "POST" });
      if (res.dev_verify_token) {
        devEmailVerifyHint.hidden = false;
        devEmailVerifyHint.textContent = `Dev token: ${res.dev_verify_token}`;
        emailVerifyTokenInput.value = res.dev_verify_token;
      }
      showToast(res.message || "Verification token sent");
    } catch (err) {
      showToast(err.message);
    }
  });

  emailVerifyForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      await apiFetch("/api/auth/verify-email", {
        method: "POST",
        body: JSON.stringify({ token: emailVerifyTokenInput.value.trim() }),
      });
      state.user.email_verified = true;
      emailVerifyForm.reset();
      showToast("Email verified successfully!");
    } catch (err) {
      showToast(err.message);
    }
  });

  // Sort Dropdown & View Toggle
  sortBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const isOpen = sortMenu.classList.contains("open");
    closeAllDropdowns();
    if (!isOpen) {
      sortMenu.classList.add("open");
      sortBtn.setAttribute("aria-expanded", "true");
    }
  });

  sortMenu.addEventListener("click", (e) => {
    const item = e.target.closest(".dropdown-item");
    if (!item) return;
    state.sort = item.dataset.sort;
    selectedSortLabel.textContent = item.textContent;
    sortMenu.querySelectorAll(".dropdown-item").forEach((d) => d.classList.remove("active"));
    item.classList.add("active");
    closeAllDropdowns();
    loadItems();
  });

  [viewGridBtn, viewMapBtn].forEach((btn) => {
    btn.addEventListener("click", () => {
      state.viewMode = btn.dataset.view;
      viewGridBtn.classList.toggle("active", state.viewMode === "grid");
      viewMapBtn.classList.toggle("active", state.viewMode === "map");
      renderListings();
      if (state.viewMode === "map") renderMap();
    });
  });

  // Review & Receipt Modal Listeners
  closeReviewModal.addEventListener("click", closeModals);
  closeReceiptModal.addEventListener("click", closeModals);

  starPicker.addEventListener("click", (e) => {
    const btn = e.target.closest(".star-btn");
    if (!btn) return;
    selectedReviewStars = Number(btn.dataset.star);
    starPicker.querySelectorAll(".star-btn").forEach((s) => {
      s.classList.toggle("active", Number(s.dataset.star) <= selectedReviewStars);
    });
  });

  reviewForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!pendingReviewBookingId) return;
    try {
      await apiFetch("/api/reviews", {
        method: "POST",
        body: JSON.stringify({
          booking_id: pendingReviewBookingId,
          rating: selectedReviewStars,
          comment: document.getElementById("reviewComment").value.trim(),
        }),
      });
      closeModals();
      showToast("Thank you! Your verified review has been published.");
      await loadItems();
    } catch (err) {
      showToast(err.message);
    }
  });

  [
    itemModalBackdrop,
    listModalBackdrop,
    authModalBackdrop,
    myRentalsModalBackdrop,
    chatModalBackdrop,
    reviewModalBackdrop,
    receiptModalBackdrop,
    pinLocationModalBackdrop,
    profileModalBackdrop,
    ownerProfileBackdrop,
    reportModalBackdrop,
    adminModalBackdrop,
  ].forEach((backdrop) => {
    backdrop.addEventListener("click", (e) => {
      if (e.target === backdrop) closeModals();
    });
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeModals();
    if (
      e.key === "/" &&
      document.activeElement.tagName !== "INPUT" &&
      document.activeElement.tagName !== "TEXTAREA"
    ) {
      e.preventDefault();
      searchInput.focus();
    }
  });

  // Photo Upload State for List an Item Modal
  const newItemImagesInput = document.getElementById("newItemImages");
  const uploadDropzone = document.getElementById("uploadDropzone");
  const uploadPreviewGrid = document.getElementById("uploadPreviewGrid");
  let selectedUploadFiles = [];

  function renderUploadPreviews() {
    uploadPreviewGrid.innerHTML = "";
    uploadPreviewGrid.hidden = selectedUploadFiles.length === 0;
    selectedUploadFiles.forEach((file, idx) => {
      const wrap = document.createElement("div");
      wrap.className = "upload-thumb";
      const img = document.createElement("img");
      img.alt = file.name;
      img.src = URL.createObjectURL(file);
      const rmBtn = document.createElement("button");
      rmBtn.type = "button";
      rmBtn.className = "upload-remove-btn";
      rmBtn.textContent = "×";
      rmBtn.addEventListener("click", () => {
        selectedUploadFiles.splice(idx, 1);
        renderUploadPreviews();
      });
      wrap.appendChild(img);
      wrap.appendChild(rmBtn);
      uploadPreviewGrid.appendChild(wrap);
    });
  }

  function addUploadFiles(files) {
    const incoming = Array.from(files).filter((f) =>
      ["image/jpeg", "image/png", "image/webp"].includes(f.type)
    );
    if (incoming.length === 0) {
      showToast("Only JPEG, PNG, and WebP images are supported.");
      return;
    }
    selectedUploadFiles = [...selectedUploadFiles, ...incoming].slice(0, 5);
    renderUploadPreviews();
  }

  newItemImagesInput.addEventListener("change", (e) => {
    addUploadFiles(e.target.files);
    newItemImagesInput.value = "";
  });

  uploadDropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    uploadDropzone.classList.add("drag-over");
  });
  uploadDropzone.addEventListener("dragleave", () => {
    uploadDropzone.classList.remove("drag-over");
  });
  uploadDropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    uploadDropzone.classList.remove("drag-over");
    if (e.dataTransfer?.files?.length) addUploadFiles(e.dataTransfer.files);
  });

  listItemForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const title = document.getElementById("newItemTitle").value.trim();
    const category = document.getElementById("newItemCategory").value;
    const pricePerDay = parseInt(document.getElementById("newItemPrice").value, 10);
    const area = document.getElementById("newItemArea").value.trim();
    const description =
      document.getElementById("newItemDesc").value.trim() ||
      "Well-maintained rental item available for flexible daily, weekly, or monthly pickup.";

    try {
      const uploadedUrls = [];
      const csrf = getCookie("rentloop_csrf");
      for (const file of selectedUploadFiles) {
        const fd = new FormData();
        fd.append("file", file);
        const res = await fetch("/api/uploads/image", {
          method: "POST",
          credentials: "same-origin",
          headers: csrf ? { "X-CSRF-Token": csrf } : {},
          body: fd,
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.detail || "Image upload failed");
        uploadedUrls.push(data.image_url);
      }

      await apiFetch("/api/items", {
        method: "POST",
        body: JSON.stringify({
          title,
          category,
          price_per_day: pricePerDay,
          area,
          city: state.location === "All Locations" ? "Bengaluru, IN" : state.location,
          lat: itemPinPos.lat,
          lng: itemPinPos.lng,
          delivery_available: document.getElementById("newItemDeliveryAvail").checked,
          delivery_fee: parseInt(document.getElementById("newItemDeliveryFee").value, 10) || 0,
          description,
          images: uploadedUrls,
        }),
      });
      listItemForm.reset();
      selectedUploadFiles = [];
      renderUploadPreviews();
      closeModals();
      await loadItems();
      showToast(`"${title}" is now live on RentLoop!`);
    } catch (err) {
      showToast(err.message);
    }
  });

  // Boot
  (async function init() {
    await restoreSession();
    await loadItems();
    renderRecentlyViewed();
  })();
})();
