(() => {
  let adminKey = "";
  let lastIssued = [];
  const $ = id => document.getElementById(id);
  const authForm = $("auth-form");
  const workspace = $("workspace");
  const authStatus = $("auth-status");
  const setStatus = (node, message, kind = "") => { node.textContent = message; node.className = "status " + kind; };
  async function api(path, options = {}) {
    const response = await fetch(path, {
      ...options,
      headers: { Authorization: "Bearer " + adminKey, ...(options.body ? { "Content-Type": "application/json" } : {}), ...(options.headers || {}) }
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.error || "Request failed (" + response.status + ")");
    return body;
  }
  authForm.addEventListener("submit", async event => {
    event.preventDefault();
    adminKey = $("api-key").value.trim();
    setStatus(authStatus, "Checking administrator access…");
    try {
      await api("/v1/admin/licenses?status=active");
      workspace.hidden = false;
      $("api-key").value = "";
      setStatus(authStatus, "Connected. Key remains in this tab's memory.", "success");
      await loadLicenses();
    } catch (error) {
      adminKey = "";
      setStatus(authStatus, error.message, "error");
    }
  });
  $("sign-out").addEventListener("click", () => {
    adminKey = ""; lastIssued = []; workspace.hidden = true; $("issued-panel").hidden = true;
    setStatus(authStatus, "Session ended.");
  });
  $("issue-form").addEventListener("submit", async event => {
    event.preventDefault();
    const button = event.submitter;
    button.disabled = true;
    try {
      const count = Number($("issue-count").value);
      if (!Number.isInteger(count) || count < 1 || count > 50) throw new Error("Choose between 1 and 50 keys.");
      const result = await api("/v1/admin/licenses", { method: "POST", body: JSON.stringify({ count }) });
      lastIssued = result.licenses || [];
      $("issued-keys").replaceChildren(...lastIssued.map(item => {
        const row = document.createElement("div"); row.className = "key-row";
        const key = document.createElement("code"); key.textContent = item.licenseKey;
        const expiry = document.createElement("small"); expiry.textContent = "Expires " + new Date(item.expiresAt).toLocaleString();
        row.append(key, expiry); return row;
      }));
      $("issued-panel").hidden = false;
      await loadLicenses();
    } catch (error) { alert(error.message); }
    finally { button.disabled = false; }
  });
  $("copy-keys").addEventListener("click", async () => {
    if (!lastIssued.length) return;
    try { await navigator.clipboard.writeText(lastIssued.map(item => item.licenseKey).join("\n")); $("copy-keys").textContent = "Copied"; }
    catch { alert("Clipboard access unavailable. Select and copy the displayed keys."); }
  });
  $("refresh").addEventListener("click", loadLicenses);
  $("status-filter").addEventListener("change", loadLicenses);
  let searchTimer;
  $("search").addEventListener("input", () => { clearTimeout(searchTimer); searchTimer = setTimeout(loadLicenses, 250); });
  async function loadLicenses() {
    setStatus($("list-status"), "Loading licenses…");
    try {
      const params = new URLSearchParams();
      if ($("search").value.trim()) params.set("q", $("search").value.trim());
      if ($("status-filter").value) params.set("status", $("status-filter").value);
      const data = await api("/v1/admin/licenses?" + params.toString());
      const body = $("licenses"); body.replaceChildren();
      for (const item of data.licenses || []) {
        const row = document.createElement("tr");
        const values = [item.id, item.status, item.createdAt, item.activatedAt, item.deviceHash ? item.deviceHash.slice(0, 12) + "…" : "—"];
        for (const value of values) { const cell = document.createElement("td"); cell.textContent = value ? (value.includes?.("T") ? new Date(value).toLocaleString() : value) : "—"; row.append(cell); }
        const action = document.createElement("td");
        if (item.status === "active") {
          const revoke = document.createElement("button"); revoke.className = "danger"; revoke.textContent = "Revoke";
          revoke.addEventListener("click", async () => {
            if (!confirm("Revoke this license? Its active token will fail online verification.")) return;
            try { await api("/v1/admin/licenses/" + encodeURIComponent(item.id) + "/revoke", { method: "POST", body: "{}" }); await loadLicenses(); }
            catch (error) { alert(error.message); }
          });
          action.append(revoke);
        } else action.textContent = "—";
        row.append(action); body.append(row);
      }
      setStatus($("list-status"), (data.licenses || []).length + " records loaded.", "success");
    } catch (error) { setStatus($("list-status"), error.message, "error"); }
  }
})();
