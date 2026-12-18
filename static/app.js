const $ = (selector, root = document) => root.querySelector(selector);

const ICONS = {
  unplug: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m19 5 3-3"/><path d="m2 22 3-3"/><path d="M6.3 20.3a2.4 2.4 0 0 0 3.4 0L12 18l-6-6-2.3 2.3a2.4 2.4 0 0 0 0 3.4Z"/><path d="M7.5 13.5 10 11"/><path d="M10.5 16.5 13 14"/><path d="m12 6 6 6 2.3-2.3a2.4 2.4 0 0 0 0-3.4l-2.6-2.6a2.4 2.4 0 0 0-3.4 0Z"/></svg>`,
  terminal: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/></svg>`,
  chip: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M15 2v2"/><path d="M15 20v2"/><path d="M2 15h2"/><path d="M2 9h2"/><path d="M20 15h2"/><path d="M20 9h2"/><path d="M9 2v2"/><path d="M9 20v2"/></svg>`,
  network: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="16" y="16" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="9" y="2" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/><path d="M12 12V8"/></svg>`,
};

const WARNING_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>`;

const LOCK_ICON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;

const state = {
  authenticated: false,
  authMode: null,
  tools: [],
  jobs: new Map(),
  activeByTool: new Map(),
  currentTool: null,
  currentJob: null,
  lastIndex: -1,
  streamAbort: null,
  retryTimer: null,
  elapsedTimer: null,
  pollTimer: null,
};

const esc = (value) =>
  String(value).replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  })[ch]);

const icon = (name) => ICONS[name] || ICONS.terminal;

async function api(path, options = {}) {
  let response;
  try {
    response = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...options,
    });
  } catch (_) {
    const error = new Error("Server non raggiungibile.");
    error.detail = "Server non raggiungibile.";
    error.status = 0;
    throw error;
  }

  if (!response.ok) {
    let detail = "Errore di rete.";
    try {
      const data = await response.json();
      if (data.detail) detail = data.detail;
    } catch (_) {
      /* risposta non JSON */
    }
    const error = new Error(typeof detail === "string" ? detail : "Richiesta non valida.");
    error.detail = detail;
    error.status = response.status;
    if (response.status === 401 && !path.startsWith("/api/auth/")) {
      handleSessionExpired();
    }
    throw error;
  }

  return response.json();
}

function formatTime(timestamp) {
  return new Date(timestamp * 1000).toLocaleTimeString("it-IT", { hour12: false });
}

function formatDuration(seconds) {
  const total = Math.max(0, Math.floor(seconds));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const pad = (n) => String(n).padStart(2, "0");
  return h > 0 ? `${h}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

function statusLabel(status) {
  return {
    running: "In esecuzione",
    completed: "Completato",
    stopped: "Fermato",
    failed: "Errore",
  }[status] || status;
}

function setOnline(online) {
  $("#status-pill").classList.toggle("offline", !online);
  $("#status-text").textContent = online ? "online" : "offline";
}

/* ---------- Auth ---------- */

function updateConnNote() {
  const el = $("#conn-note");
  const secure = location.protocol === "https:";
  el.className = `conn-note ${secure ? "secure" : "insecure"}`;
  el.innerHTML = secure
    ? `${LOCK_ICON}<span>Connessione cifrata con HTTPS</span>`
    : `${WARNING_ICON}<span>Connessione non cifrata (HTTP)</span>`;
}

function setAuthError(errors) {
  const box = $("#auth-error");
  box.innerHTML = "";
  for (const error of errors) {
    const line = document.createElement("div");
    line.textContent = error;
    box.append(line);
  }
  box.hidden = errors.length === 0;
}

function showAuth(mode, message) {
  state.authenticated = false;
  state.authMode = mode;

  $("#app-view").hidden = true;
  $("#user-area").hidden = true;
  $("#auth-view").hidden = false;

  const setup = mode === "setup";
  $("#auth-title").textContent = setup ? "Primo accesso" : "Accedi";
  $("#auth-subtitle").textContent = setup
    ? "Imposta il nome utente e la password di amministrazione. Le credenziali restano salvate solo sul Raspberry Pi."
    : "Inserisci le credenziali per usare gli strumenti.";
  $("#auth-confirm-field").hidden = !setup;
  $("#auth-note").textContent = setup
    ? "La password viene salvata sul dispositivo come hash PBKDF2 con salt: mai in chiaro e mai nel codice."
    : "";

  const username = $("#auth-username");
  const password = $("#auth-password");
  const confirm = $("#auth-confirm");
  username.value = setup ? "admin" : "";
  password.value = "";
  confirm.value = "";
  username.autocomplete = "username";
  password.autocomplete = setup ? "new-password" : "current-password";
  confirm.autocomplete = "new-password";

  const submit = $("#auth-submit");
  submit.disabled = false;
  submit.textContent = setup ? "Crea password" : "Accedi";

  setAuthError(message ? [message] : []);
  updateConnNote();
  (setup ? password : username).focus();
}

function handleSessionExpired() {
  if (!state.authenticated) return;
  state.authenticated = false;
  hideDrawer();
  showAuth("login", "Sessione scaduta. Accedi di nuovo.");
}

$("#auth-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const mode = state.authMode;
  if (!mode) return;

  const username = $("#auth-username").value.trim();
  const password = $("#auth-password").value;
  const confirm = $("#auth-confirm").value;
  const submit = $("#auth-submit");

  const errors = [];
  if (!username) errors.push("Inserisci il nome utente.");
  if (!password) errors.push("Inserisci la password.");
  if (mode === "setup") {
    if (password && password.length < 8) {
      errors.push("La password deve avere almeno 8 caratteri.");
    }
    if (password !== confirm) errors.push("Le due password non coincidono.");
  }
  if (errors.length) {
    setAuthError(errors);
    return;
  }

  submit.disabled = true;
  submit.textContent = "Attendere…";
  $("#auth-error").hidden = true;

  try {
    const data = await api(`/api/auth/${mode}`, {
      method: "POST",
      body: JSON.stringify({ username, password }),
    });
    await enterApp(data.username);
  } catch (error) {
    const detail = error.detail;
    setAuthError(
      Array.isArray(detail)
        ? detail
        : [typeof detail === "string" ? detail : "Operazione non riuscita."]
    );
    submit.disabled = false;
    submit.textContent = mode === "setup" ? "Crea password" : "Accedi";
  }
});

async function enterApp(username) {
  state.authenticated = true;
  state.authMode = null;

  $("#auth-view").hidden = true;
  $("#app-view").hidden = false;
  $("#user-area").hidden = false;
  $("#user-name").textContent = username;

  try {
    const [info, tools, jobs] = await Promise.all([
      api("/api/info"),
      api("/api/tools"),
      api("/api/jobs"),
    ]);

    $("#host-info").textContent = `${info.hostname} · v${info.version}`;
    state.tools = tools;
    setJobs(jobs);
    renderTools();
    setOnline(true);

    const hash = location.hash.slice(1);
    if (hash && state.tools.some((tool) => tool.id === hash)) {
      openTool(hash);
    }
  } catch (error) {
    if (error.status !== 401) {
      setOnline(false);
      $("#host-info").textContent = "server non raggiungibile";
    }
  }
}

$("#logout-btn").addEventListener("click", async () => {
  try {
    await api("/api/auth/logout", { method: "POST" });
  } catch (_) {
    /* esce comunque lato client */
  }
  hideDrawer();
  state.tools = [];
  state.jobs.clear();
  state.activeByTool.clear();
  $("#tools").innerHTML = "";
  showAuth("login");
});

/* ---------- Rendering ---------- */

function setJobs(jobs) {
  state.jobs.clear();
  state.activeByTool.clear();
  for (const job of jobs) {
    state.jobs.set(job.id, job);
    if (job.status === "running") state.activeByTool.set(job.tool_id, job);
  }
}

function latestJobForTool(toolId) {
  let latest = null;
  for (const job of state.jobs.values()) {
    if (job.tool_id === toolId && (!latest || job.started_at > latest.started_at)) {
      latest = job;
    }
  }
  return latest;
}

function renderTools() {
  const grid = $("#tools");
  grid.innerHTML = "";
  $("#empty-tools").hidden = state.tools.length > 0;

  for (const tool of state.tools) {
    const running = state.activeByTool.get(tool.id);
    const card = document.createElement("button");
    card.type = "button";
    card.className = "tool-card";
    card.innerHTML = `
      <div class="card-top">
        <span class="tool-icon" aria-hidden="true">${icon(tool.icon)}</span>
        ${
          running
            ? `<span class="badge running"><span class="dot"></span>In esecuzione</span>`
            : `<span class="badge">Pronto</span>`
        }
      </div>
      <h3>${esc(tool.name)}</h3>
      <p>${esc(tool.description)}</p>
      <span class="card-cta">Apri strumento
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>
      </span>`;
    card.addEventListener("click", () => openTool(tool.id));
    grid.append(card);
  }
}

function buildForm(tool) {
  const form = $("#tool-form");
  form.innerHTML = "";

  if (tool.confirm) {
    const notice = document.createElement("div");
    notice.className = "notice";
    notice.innerHTML = `${WARNING_ICON}<span>${esc(tool.confirm)}</span>`;
    form.append(notice);
  }

  for (const field of tool.fields) {
    const wrap = document.createElement("label");
    wrap.className = "field";

    const label = document.createElement("span");
    label.className = "field-label";
    label.textContent = field.label;
    if (field.required) {
      const required = document.createElement("em");
      required.textContent = " *";
      label.append(required);
    }
    wrap.append(label);

    let input;
    if (field.type === "select") {
      input = document.createElement("select");
      for (const option of field.options || []) {
        const el = document.createElement("option");
        el.value = option.value;
        el.textContent = option.label;
        if (field.default != null && String(field.default) === String(option.value)) {
          el.selected = true;
        }
        input.append(el);
      }
    } else if (field.type === "checkbox") {
      input = document.createElement("input");
      input.type = "checkbox";
      input.className = "switch";
      input.checked = Boolean(field.default);
      wrap.classList.add("field-inline");
    } else {
      input = document.createElement("input");
      input.type = field.type === "number" ? "number" : "text";
      if (field.type === "number") {
        if (field.min != null) input.min = field.min;
        if (field.max != null) input.max = field.max;
        if (field.step != null) input.step = field.step;
      }
      if (field.default != null) input.value = field.default;
      if (field.placeholder) input.placeholder = field.placeholder;
    }

    input.name = field.name;
    input.id = `field-${field.name}`;
    input.autocomplete = "off";
    wrap.append(input);

    if (field.help) {
      const help = document.createElement("span");
      help.className = "field-help";
      help.textContent = field.help;
      wrap.append(help);
    }

    form.append(wrap);
  }
}

function collectValues() {
  const values = {};
  if (!state.currentTool) return values;

  for (const field of state.currentTool.fields) {
    const input = $(`#tool-form [name="${field.name}"]`);
    if (!input) continue;
    if (field.type === "checkbox") {
      values[field.name] = input.checked;
    } else if (input.value.trim() === "") {
      values[field.name] = null;
    } else {
      values[field.name] = input.value;
    }
  }
  return values;
}

function showFormErrors(errors) {
  const box = $("#form-errors");
  box.innerHTML = "";
  for (const error of errors) {
    const line = document.createElement("div");
    line.textContent = error;
    box.append(line);
  }
  box.hidden = false;
}

/* ---------- Drawer ---------- */

function showDrawer() {
  const drawer = $("#drawer");
  const backdrop = $("#drawer-backdrop");
  drawer.hidden = false;
  backdrop.hidden = false;
  requestAnimationFrame(() => {
    drawer.classList.add("open");
    backdrop.classList.add("open");
  });
  document.body.classList.add("drawer-open");
}

function hideDrawer() {
  const drawer = $("#drawer");
  const backdrop = $("#drawer-backdrop");
  drawer.classList.remove("open");
  backdrop.classList.remove("open");
  document.body.classList.remove("drawer-open");
  detachStream();
  state.currentTool = null;
  state.currentJob = null;
  state.lastIndex = -1;
  history.replaceState(null, "", location.pathname);
  setTimeout(() => {
    if (!drawer.classList.contains("open")) {
      drawer.hidden = true;
      backdrop.hidden = true;
    }
  }, 260);
}

function openTool(id) {
  const tool = state.tools.find((item) => item.id === id);
  if (!tool) return;

  state.currentTool = tool;
  $("#drawer-icon").innerHTML = icon(tool.icon);
  $("#drawer-name").textContent = tool.name;
  $("#drawer-desc").textContent = tool.description;
  $("#form-errors").hidden = true;
  buildForm(tool);

  const job = state.activeByTool.get(tool.id) || latestJobForTool(tool.id);
  state.currentJob = null;
  state.lastIndex = -1;
  clearConsole();

  if (job) {
    attachJob(job, { fresh: true });
  } else {
    detachStream();
    resetJobUI();
  }

  showDrawer();
  history.replaceState(null, "", `#${tool.id}`);
}

/* ---------- Job UI ---------- */

function updateJobUI(job) {
  const running = job.status === "running";
  const runBtn = $("#run-btn");
  const stopBtn = $("#stop-btn");

  runBtn.hidden = running;
  runBtn.disabled = running;
  stopBtn.hidden = !running;
  stopBtn.disabled = false;
  stopBtn.textContent = "Ferma";

  $("#tool-form")
    .querySelectorAll("input, select")
    .forEach((el) => {
      el.disabled = running;
    });

  const chip = $("#job-status");
  chip.className = `job-status ${job.status}`;
  chip.innerHTML = `<span class="dot"></span><span class="job-status-text">${statusLabel(job.status)}</span><span class="job-elapsed" id="job-elapsed"></span>`;

  if (running) {
    startElapsed(job.started_at);
  } else {
    clearInterval(state.elapsedTimer);
    state.elapsedTimer = null;
    const end = job.ended_at || job.started_at;
    let text = ` · ${formatDuration(end - job.started_at)}`;
    if (job.status === "failed" && job.exit_code != null) {
      text += ` · exit ${job.exit_code}`;
    }
    $("#job-elapsed").textContent = text;
  }
}

function startElapsed(startedAt) {
  clearInterval(state.elapsedTimer);
  const tick = () => {
    const span = $("#job-elapsed");
    if (!span) return;
    span.textContent = ` · ${formatDuration(Date.now() / 1000 - startedAt)}`;
  };
  tick();
  state.elapsedTimer = setInterval(tick, 1000);
}

function resetJobUI() {
  clearInterval(state.elapsedTimer);
  state.elapsedTimer = null;
  $("#run-btn").hidden = false;
  $("#run-btn").disabled = false;
  $("#stop-btn").hidden = true;
  $("#tool-form")
    .querySelectorAll("input, select")
    .forEach((el) => {
      el.disabled = false;
    });

  const chip = $("#job-status");
  chip.className = "job-status idle";
  chip.innerHTML = `<span class="dot"></span><span class="job-status-text">Pronto</span><span class="job-elapsed" id="job-elapsed"></span>`;
  $("#form-errors").hidden = true;
  setConsolePlaceholder();
}

function attachJob(job, { fresh }) {
  detachStream();
  state.currentJob = job;
  if (fresh) {
    state.lastIndex = -1;
    clearConsole();
  }
  updateJobUI(job);
  streamJob(job.id, state.lastIndex + 1);
}

function finishJob(job) {
  state.jobs.set(job.id, job);
  if (job.status !== "running") state.activeByTool.delete(job.tool_id);
  renderTools();

  if (!state.currentJob || state.currentJob.id !== job.id) return;
  state.currentJob = job;
  updateJobUI(job);
  detachStream();
}

/* ---------- Console ---------- */

function setConsolePlaceholder() {
  const consoleEl = $("#console");
  consoleEl.innerHTML =
    '<div class="console-placeholder">L\'output dello strumento apparirà qui.</div>';
}

function clearConsole() {
  setConsolePlaceholder();
}

function appendLog(line) {
  const consoleEl = $("#console");
  const nearBottom =
    consoleEl.scrollHeight - consoleEl.scrollTop - consoleEl.clientHeight < 60;

  consoleEl.querySelector(".console-placeholder")?.remove();

  const el = document.createElement("div");
  el.className = "log-line";
  const timestamp = document.createElement("span");
  timestamp.className = "log-ts";
  timestamp.textContent = `[${formatTime(line.ts)}]`;
  el.append(timestamp, document.createTextNode(line.text));
  consoleEl.append(el);

  while (consoleEl.children.length > 3000) {
    consoleEl.firstElementChild.remove();
  }

  if (nearBottom) consoleEl.scrollTop = consoleEl.scrollHeight;
}

/* ---------- Streaming ---------- */

function detachStream() {
  if (state.streamAbort) {
    state.streamAbort.abort();
    state.streamAbort = null;
  }
  if (state.retryTimer) {
    clearTimeout(state.retryTimer);
    state.retryTimer = null;
  }
  if (state.elapsedTimer) {
    clearInterval(state.elapsedTimer);
    state.elapsedTimer = null;
  }
}

function parseEvent(raw) {
  let event = "message";
  let data = "";
  for (const line of raw.split("\n")) {
    if (line.startsWith("event:")) event = line.slice(6).trim();
    else if (line.startsWith("data:")) data += line.slice(5).trim();
  }
  return data ? { event, data } : null;
}

async function streamJob(jobId, from) {
  const abort = new AbortController();
  state.streamAbort = abort;

  try {
    const response = await fetch(
      `/api/jobs/${jobId}/stream?from=${Math.max(0, from)}`,
      { signal: abort.signal }
    );

    if (response.status === 401) {
      handleSessionExpired();
      return;
    }

    if (response.status === 404) {
      if (state.currentJob?.id === jobId) {
        state.currentJob = null;
        resetJobUI();
        appendLog({ ts: Date.now() / 1000, text: "Job non più disponibile (server riavviato?)." });
      }
      return;
    }

    if (!response.ok || !response.body) {
      throw new Error(`HTTP ${response.status}`);
    }

    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });

      let separator;
      while ((separator = buffer.indexOf("\n\n")) !== -1) {
        const raw = buffer.slice(0, separator);
        buffer = buffer.slice(separator + 2);
        const event = parseEvent(raw);
        if (event) handleStreamEvent(event);
      }
    }
  } catch (error) {
    if (abort.signal.aborted || state.currentJob?.id !== jobId) return;
    state.retryTimer = setTimeout(() => streamJob(jobId, state.lastIndex + 1), 2000);
  }
}

function handleStreamEvent({ event, data }) {
  if (event === "line") {
    let line;
    try {
      line = JSON.parse(data);
    } catch (_) {
      return;
    }
    if (line.i <= state.lastIndex) return;
    state.lastIndex = line.i;
    appendLog(line);
  } else if (event === "end") {
    let job;
    try {
      job = JSON.parse(data);
    } catch (_) {
      return;
    }
    finishJob(job);
  }
}

/* ---------- Data refresh ---------- */

async function refreshJobs() {
  if (!state.authenticated) return;
  try {
    const jobs = await api("/api/jobs");
    setJobs(jobs);
    renderTools();
    setOnline(true);

    if (
      state.currentJob &&
      state.currentJob.status === "running" &&
      state.jobs.has(state.currentJob.id)
    ) {
      const current = state.jobs.get(state.currentJob.id);
      if (current.status !== "running") finishJob(current);
    }
  } catch (error) {
    if (error.status !== 401) setOnline(false);
  }
}

/* ---------- Events ---------- */

$("#drawer-close").addEventListener("click", hideDrawer);
$("#drawer-backdrop").addEventListener("click", hideDrawer);

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !$("#drawer").hidden) hideDrawer();
});

$("#run-btn").addEventListener("click", async () => {
  const tool = state.currentTool;
  if (!tool) return;

  const button = $("#run-btn");
  button.disabled = true;
  $("#form-errors").hidden = true;

  try {
    const job = await api(`/api/tools/${tool.id}/run`, {
      method: "POST",
      body: JSON.stringify(collectValues()),
    });
    state.activeByTool.set(tool.id, job);
    state.currentJob = null;
    state.lastIndex = -1;
    renderTools();
    attachJob(job, { fresh: true });
  } catch (error) {
    if (error.status === 401) return;
    const detail = error.detail;
    showFormErrors(
      Array.isArray(detail)
        ? detail
        : [typeof detail === "string" ? detail : "Impossibile avviare lo strumento."]
    );
    button.disabled = false;
  }
});

$("#stop-btn").addEventListener("click", async () => {
  const job = state.currentJob;
  if (!job) return;

  const button = $("#stop-btn");
  button.disabled = true;
  button.textContent = "Arresto…";

  try {
    await api(`/api/jobs/${job.id}/stop`, { method: "POST" });
  } catch (error) {
    if (error.status === 401) return;
    if (error.status !== 409) {
      showFormErrors([typeof error.detail === "string" ? error.detail : "Impossibile fermare il job."]);
    }
    button.disabled = false;
    button.textContent = "Ferma";
  }
});

$("#clear-log").addEventListener("click", clearConsole);

/* ---------- Init ---------- */

async function init() {
  state.pollTimer = setInterval(refreshJobs, 5000);
  updateConnNote();

  try {
    const status = await api("/api/auth/status");
    setOnline(true);
    $("#host-info").textContent = `${status.hostname} · v${status.version}`;

    if (status.setup_required) {
      showAuth("setup");
    } else if (!status.authenticated) {
      showAuth("login");
    } else {
      await enterApp(status.username);
    }
  } catch (_) {
    setOnline(false);
    $("#host-info").textContent = "server non raggiungibile";
    showAuth("login", "Server non raggiungibile.");
  }
}

init();
