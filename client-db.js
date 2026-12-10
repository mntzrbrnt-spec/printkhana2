const listeners = new Set();
const auth = { currentUser: null, ready: false, listeners: new Set() };

async function api(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...(options.method && options.method !== "GET" ? { "X-Requested-With": "PrintKhana" } : {}),
      ...(options.headers || {})
    }
  });
  const text = await response.text();
  let data = null;
  if (text) {
    try { data = JSON.parse(text); } catch { data = { message: text }; }
  }
  if (!response.ok) {
    const error = new Error(data?.message || "تعذّر الاتصال بالخادم.");
    error.code = data?.error || "request_failed";
    error.status = response.status;
    throw error;
  }
  return data;
}

function notifyAuth() {
  for (const callback of auth.listeners) callback(auth.currentUser);
}

export function initializeApp(config) { return config || {}; }
export function getAuth() { return auth; }
export function getFirestore() { return {}; }

export async function signInAnonymously(authRef) {
  try {
    const result = await api("/api/auth/me");
    authRef.currentUser = result.authenticated
      ? { uid: "admin-session", email: "admin@printkhana.local", isAnonymous: false }
      : { uid: "staff-session", isAnonymous: true };
  } catch {
    authRef.currentUser = { uid: "staff-session", isAnonymous: true };
  }
  authRef.ready = true;
  notifyAuth();
  return { user: authRef.currentUser };
}

export async function signInWithEmailAndPassword(authRef, _email, pin) {
  await api("/api/admin/login", { method: "POST", body: JSON.stringify({ pin }) });
  authRef.currentUser = { uid: "admin-session", email: "admin@printkhana.local", isAnonymous: false };
  authRef.ready = true;
  notifyAuth();
  return { user: authRef.currentUser };
}

export async function createUserWithEmailAndPassword() {
  throw new Error("بوابة إنشاء الحسابات معطلة؛ استخدم رمز المدير المهيأ للموقع.");
}

export async function updatePassword(_user, newPin) {
  await api("/api/admin/change-pin", { method: "POST", body: JSON.stringify({ newPin }) });
}

export async function signOut(authRef) {
  try { await api("/api/admin/logout", { method: "POST", body: "{}" }); }
  finally {
    authRef.currentUser = { uid: "staff-session", isAnonymous: true };
    authRef.ready = true;
    notifyAuth();
  }
}

export function onAuthStateChanged(authRef, callback) {
  authRef.listeners.add(callback);
  if (authRef.ready) queueMicrotask(() => callback(authRef.currentUser));
  return () => authRef.listeners.delete(callback);
}

export function collection(_db, ...parts) {
  const dataIndex = parts.indexOf("data");
  const name = dataIndex >= 0 ? parts[dataIndex + 1] : parts.at(-1);
  return { kind: "collection", name };
}

export function doc(_db, ...parts) {
  const dataIndex = parts.indexOf("data");
  const name = dataIndex >= 0 ? parts[dataIndex + 1] : parts.at(-2);
  const id = dataIndex >= 0 ? parts[dataIndex + 2] : parts.at(-1);
  return { kind: "document", name, id };
}

function toSnapshot(ref, result) {
  if (ref.kind === "collection") {
    const list = Array.isArray(result) ? result : [];
    return { docs: list.map(item => ({ id: item.id, data: () => {
      const { id: _id, ...fields } = item;
      return fields;
    } })) };
  }
  const exists = Boolean(result && typeof result === "object");
  return { exists: () => exists, data: () => {
    if (!exists) return undefined;
    const { id: _id, ...fields } = result;
    return fields;
  } };
}

async function readRef(ref) {
  if (ref.kind === "collection") return api(`/api/${encodeURIComponent(ref.name)}`);
  try { return await api(`/api/${encodeURIComponent(ref.name)}/${encodeURIComponent(ref.id)}`); }
  catch (error) {
    if (error.status === 404) return null;
    throw error;
  }
}

export function onSnapshot(ref, onValue, onError = () => {}) {
  let closed = false;
  let busy = false;
  let previous = "";
  const poll = async () => {
    if (closed || busy || document.hidden) return;
    busy = true;
    try {
      const value = await readRef(ref);
      const serialized = JSON.stringify(value);
      if (serialized !== previous) {
        previous = serialized;
        onValue(toSnapshot(ref, value));
      }
    } catch (error) {
      onError(error);
    } finally {
      busy = false;
    }
  };
  poll();
  const timer = window.setInterval(poll, 5000);
  const visibility = () => { if (!document.hidden) poll(); };
  document.addEventListener("visibilitychange", visibility);
  return () => {
    closed = true;
    window.clearInterval(timer);
    document.removeEventListener("visibilitychange", visibility);
  };
}

export async function setDoc(ref, value) {
  return api(`/api/${encodeURIComponent(ref.name)}/${encodeURIComponent(ref.id)}`, {
    method: "PUT", body: JSON.stringify(value)
  });
}

export async function updateDoc(ref, value) {
  return api(`/api/${encodeURIComponent(ref.name)}/${encodeURIComponent(ref.id)}`, {
    method: "PATCH", body: JSON.stringify(value)
  });
}

export async function deleteDoc(ref) {
  return api(`/api/${encodeURIComponent(ref.name)}/${encodeURIComponent(ref.id)}`, { method: "DELETE" });
}
