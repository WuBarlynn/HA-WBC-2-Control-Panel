export const S = {
  token: localStorage.getItem("wbc_token") || "",
  overview: [],
  currentId: null,
  pollTimer: null,
  pollAbort: null,
  pollSeq: 0,
  pollInflight: false,
  pollPending: false,
  progressTimer: null,
  authMode: "login",
  cardHTML: new Map(),
  drawerSnap: { b: "", k: "" },
  passkeys: 0,
  rpId: "",
  homeKitTimer: null,
  homeKitSnap: "",
};

export const $ = (sel, root) => (root || document).querySelector(sel);
