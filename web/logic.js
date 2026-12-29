/* 可独立测试的状态转换与轮询决策 */
export function powerLabel(item) {
  const state = (item && item.deviceState) || {};
  if (item && item.reachability === "unknown") return "unknown";
  if (!item || !item.online) return "offline";
  if (!item.deviceState) return "error";
  if (typeof state.pW !== "boolean") return "unknown";
  return state.pW ? "on" : "off";
}

export function shouldApplyOverview(seq, currentSeq) {
  return seq === currentSeq;
}

export function nextPollAction({ hidden, inflight, pending, token }) {
  if (hidden) return "pause";
  if (inflight) return "coalesce";
  if (pending) return "refresh";
  if (!token) return "stop";
  return "schedule";
}
