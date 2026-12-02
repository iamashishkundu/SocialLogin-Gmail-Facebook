import { AUTH_CONFIG } from "/config.js";
import {
  createCodeChallenge,
  decodeJwt,
  generateRandomString,
  parsePictureUrl,
} from "/pkce.js";

const SESSION_STORAGE_KEY = "cognito_social_tokens_v1";
const PKCE_STATE_KEY = "cognito_social_pkce_v1";
const REDIRECT_URI = window.location.origin;

const els = {
  loginCard: document.getElementById("login-card"),
  accountCard: document.getElementById("account-card"),
  alertBanner: document.getElementById("alert-banner"),
  accountAlert: document.getElementById("account-alert"),
  loadingState: document.getElementById("loading-state"),
  loadingText: document.getElementById("loading-text"),
  loginActions: document.getElementById("login-actions"),
  loginGoogleBtn: document.getElementById("login-google-btn"),
  loginFacebookBtn: document.getElementById("login-facebook-btn"),
  loginHostedBtn: document.getElementById("login-hosted-btn"),
  profileAvatar: document.getElementById("profile-avatar"),
  profileAvatarFallback: document.getElementById("profile-avatar-fallback"),
  profileName: document.getElementById("profile-name"),
  profileEmail: document.getElementById("profile-email"),
  profileProvider: document.getElementById("profile-provider"),
  profileUserId: document.getElementById("profile-userid"),
  profileCreated: document.getElementById("profile-created"),
  profileLastLogin: document.getElementById("profile-last-login"),
  refreshProfileBtn: document.getElementById("refresh-profile-btn"),
  logoutBtn: document.getElementById("logout-btn"),
  rawJson: document.getElementById("raw-json"),
};

const showAlert = (target, type, message) => {
  target.textContent = message;
  target.className = `alert alert-${type}`;
};

const clearAlerts = () => {
  els.alertBanner.className = "alert hidden";
  els.accountAlert.className = "alert hidden";
};

const setLoading = (isLoading, text = "Signing you in...") => {
  els.loadingText.textContent = text;
  els.loadingState.classList.toggle("hidden", !isLoading);
  els.loginActions.classList.toggle("hidden", isLoading);
};

const loadTokens = () => {
  try {
    const raw = sessionStorage.getItem(SESSION_STORAGE_KEY);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
};

const saveTokens = (tokens) => {
  if (!tokens) {
    sessionStorage.removeItem(SESSION_STORAGE_KEY);
    return;
  }
  sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(tokens));
};

const formatDate = (isoString) => {
  if (!isoString) {
    return "-";
  }
  const date = new Date(isoString);
  return Number.isNaN(date.getTime()) ? isoString : date.toLocaleString();
};

const showLoginView = () => {
  document.title = "Sign in";
  els.accountCard.classList.add("hidden");
  els.loginCard.classList.remove("hidden");
};

const showAccountView = (user, tokens) => {
  document.title = "Your Account";
  els.loginCard.classList.add("hidden");
  els.accountCard.classList.remove("hidden");

  const displayName = user?.name || user?.email || "Authenticated User";
  els.profileName.textContent = displayName;
  els.profileEmail.textContent = user?.email || "No email provided";
  els.profileProvider.textContent = `Signed in with ${user?.provider || "Cognito"}`;
  els.profileUserId.textContent = user?.userId || "-";
  els.profileCreated.textContent = formatDate(user?.createdAt);
  els.profileLastLogin.textContent = formatDate(user?.lastLoginAt);

  const avatarUrl = parsePictureUrl(user?.picture);
  if (avatarUrl) {
    els.profileAvatar.src = avatarUrl;
    els.profileAvatar.classList.remove("hidden");
    els.profileAvatarFallback.classList.add("hidden");
  } else {
    els.profileAvatar.classList.add("hidden");
    els.profileAvatarFallback.textContent = String(displayName).slice(0, 1).toUpperCase();
    els.profileAvatarFallback.classList.remove("hidden");
  }

  els.rawJson.textContent = JSON.stringify(
    {
      profile: user,
      accessTokenClaims: decodeJwt(tokens?.access_token)?.payload ?? null,
    },
    null,
    2
  );
};

const startLogin = async (identityProvider = null) => {
  clearAlerts();
  setLoading(true, `Redirecting to ${identityProvider || "Cognito"}...`);

  const codeVerifier = generateRandomString(64);
  const state = generateRandomString(32);
  const codeChallenge = await createCodeChallenge(codeVerifier);

  sessionStorage.setItem(PKCE_STATE_KEY, JSON.stringify({ codeVerifier, state }));

  const authUrl = new URL(`${AUTH_CONFIG.cognitoDomain}/oauth2/authorize`);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("client_id", AUTH_CONFIG.clientId);
  authUrl.searchParams.set("redirect_uri", REDIRECT_URI);
  authUrl.searchParams.set("scope", AUTH_CONFIG.scopes);
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("code_challenge_method", "S256");
  authUrl.searchParams.set("code_challenge", codeChallenge);
  if (identityProvider) {
    authUrl.searchParams.set("identity_provider", identityProvider);
  }

  window.location.assign(authUrl.toString());
};

const exchangeCodeForTokens = async (code, state) => {
  const savedRaw = sessionStorage.getItem(PKCE_STATE_KEY);
  sessionStorage.removeItem(PKCE_STATE_KEY);

  if (!savedRaw) {
    throw new Error("Sign-in session expired. Please try again.");
  }

  const saved = JSON.parse(savedRaw);
  if (!saved.state || saved.state !== state) {
    throw new Error("Security state mismatch. Please sign in again.");
  }

  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: AUTH_CONFIG.clientId,
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: saved.codeVerifier,
  });

  const response = await fetch(`${AUTH_CONFIG.cognitoDomain}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: body.toString(),
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.error_description || payload.error || "Token exchange failed.");
  }

  saveTokens(payload);
  return payload;
};

const fetchUserProfile = async () => {
  const tokens = loadTokens();
  if (!tokens?.access_token) {
    showLoginView();
    return;
  }

  const response = await fetch(`${AUTH_CONFIG.apiUrl}/me`, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${tokens.access_token}`,
      "Content-Type": "application/json",
    },
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (response.status === 401) {
      saveTokens(null);
      showLoginView();
      showAlert(els.alertBanner, "error", "Your session expired. Please sign in again.");
      return;
    }
    throw new Error(payload.message || `API returned HTTP ${response.status}`);
  }

  showAccountView(payload?.data?.user, tokens);
};

const signOut = async () => {
  const tokens = loadTokens();
  els.logoutBtn.disabled = true;

  if (tokens?.refresh_token) {
    try {
      await fetch(`${AUTH_CONFIG.cognitoDomain}/oauth2/revoke`, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          token: tokens.refresh_token,
          client_id: AUTH_CONFIG.clientId,
        }).toString(),
      });
    } catch {
      // Proceed to Cognito logout even if token revocation fails
    }
  }

  saveTokens(null);
  sessionStorage.removeItem(PKCE_STATE_KEY);

  const logoutUrl = new URL(`${AUTH_CONFIG.cognitoDomain}/logout`);
  logoutUrl.searchParams.set("client_id", AUTH_CONFIG.clientId);
  logoutUrl.searchParams.set("logout_uri", REDIRECT_URI);
  window.location.assign(logoutUrl.toString());
};

const handleOAuthCallback = async () => {
  const params = new URLSearchParams(window.location.search);
  const error = params.get("error");
  const errorDesc = params.get("error_description");
  const code = params.get("code");
  const state = params.get("state");

  if (!error && !code) {
    return false;
  }

  window.history.replaceState({}, document.title, window.location.pathname);

  if (error) {
    showAlert(els.alertBanner, "error", errorDesc || error);
    return false;
  }

  setLoading(true, "Completing sign-in...");
  try {
    await exchangeCodeForTokens(code, state);
    await fetchUserProfile();
    return true;
  } catch (err) {
    setLoading(false);
    showLoginView();
    showAlert(els.alertBanner, "error", err.message);
    return false;
  }
};

els.loginGoogleBtn.addEventListener("click", () => startLogin("Google"));
els.loginFacebookBtn.addEventListener("click", () => startLogin("Facebook"));
els.loginHostedBtn.addEventListener("click", () => startLogin(null));

els.refreshProfileBtn.addEventListener("click", async () => {
  clearAlerts();
  els.refreshProfileBtn.disabled = true;
  try {
    await fetchUserProfile();
    showAlert(els.accountAlert, "success", "Profile refreshed.");
  } catch (err) {
    showAlert(els.accountAlert, "error", err.message);
  } finally {
    els.refreshProfileBtn.disabled = false;
  }
});

els.logoutBtn.addEventListener("click", signOut);

const init = async () => {
  const handled = await handleOAuthCallback();
  if (handled) {
    return;
  }

  if (loadTokens()?.access_token) {
    try {
      await fetchUserProfile();
      return;
    } catch (err) {
      showLoginView();
      showAlert(els.alertBanner, "error", err.message);
      return;
    }
  }

  showLoginView();
};

init();
