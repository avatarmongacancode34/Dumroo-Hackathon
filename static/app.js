(() => {
  const TERMINAL = new Set(["done", "failed", "manual_triage", "escalated_no_agent", "escalated_max_retries"]);
  const $ = (id) => document.getElementById(id);
  let state = null;
  let selectedTaskId = null;
  let pollTimer = null;

  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const pill = (text, tone = "") => `<span class="pill${tone ? " pill-" + tone : ""}">${esc(text)}</span>`;
  const tone = (s) => {
    const k = String(s || "").toLowerCase();
    if (["active", "ok", "done", "accepted", "pass", "selected"].includes(k)) return "green";
    if (["paused", "backup", "assigned", "extracted", "manual_triage"].includes(k)) return "amber";
    if (["quarantined", "flagged", "rejected", "revoked", "fail"].includes(k) || k.startsWith("escalated")) return "red";
    return "";
  };

  function showBanner(msg, kind = "info") {
    $("banner-text").textContent = msg;
    $("banner").className = `banner ${kind}`;
  }
  const clearBanner = () => { $("banner").className = "banner hidden"; };

  async function api(path, opts = {}) {
    const init = { headers: { "Content-Type": "application/json" }, ...opts };
    if (init.body && typeof init.body !== "string") init.body = JSON.stringify(init.body);
    const res = await fetch(path, init);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = data.detail || `${res.status} ${res.statusText}`;
      showBanner(`Error: ${msg}`, "error");
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  function renderTable(headers, rowsHtml) {
    return `<div class="table-wrap"><table><thead><tr>${headers.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rowsHtml}</tbody></table></div>`;
  }

  function renderAgents(agents) {
    $("agent-count").textContent = `${agents.length} enrolled`;
    $("agents-tbody").innerHTML = agents.map((a) => `<tr>
      <td class="mono">${esc(a.agent_id)}</td>
      <td class="mono">${esc(a.owner_id)}</td>
      <td><div>${esc((a.capabilities || []).join(", "))}</div><div class="muted mono">${esc((a.permissions || []).join(", "))}</div></td>
      <td class="mono">${esc(a.trust_score)}</td>
      <td class="mono">${esc(a.completed_tasks)}</td>
      <td class="mono">$${esc(a.permanent_max_amount_scope)}</td>
      <td class="mono">$${esc(a.effective_limit)}</td>
      <td>${pill(a.status, tone(a.status))}${a.quarantine_reason ? `<span class="reason-text">${esc(a.quarantine_reason)}</span>` : ""}</td>
      <td><div class="btn-row">
        <button class="btn btn-xs" data-agent="${esc(a.agent_id)}" data-status="paused" ${a.status === "paused" ? "disabled" : ""}>Pause</button>
        <button class="btn btn-xs" data-agent="${esc(a.agent_id)}" data-status="active" ${a.status === "active" ? "disabled" : ""}>Resume</button>
        <button class="btn btn-xs" data-agent="${esc(a.agent_id)}" data-status="quarantined" ${a.status === "quarantined" ? "disabled" : ""}>Quarantine</button>
      </div></td>
    </tr>`).join("");
  }

  function renderSamples(samples) {
    const sel = $("sample-select");
    const prev = sel.value;
    const keys = Object.keys(samples || {});
    sel.innerHTML = keys.map((k) => `<option value="${esc(k)}">${esc(k)}</option>`).join("");
    if (prev && samples[prev]) sel.value = prev;
    else if (keys.length) {
      sel.value = keys[0];
      if (!$("invoice-text").value.trim()) $("invoice-text").value = samples[keys[0]];
    }
  }

  function renderTaskTrace(task) {
    const box = $("task-trace");
    if (!task) {
      box.innerHTML = `<p class="muted">Run or select a task to inspect discovery decisions, attempts, extraction, and verification.</p>`;
      return;
    }
    const discEvents = (state?.audit || []).filter((e) => e.task_id === task.task_id && e.event_type === "DISCOVERED");
    const discHtml = discEvents.length
      ? discEvents.map((ev) => {
          const d = ev.details || {};
          const rows = (d.decisions || []).map((c) => `<tr><td class="mono">${esc(c.agent_id)}</td><td>${pill(c.decision, tone(c.decision))}</td><td>${esc(c.reason)}</td><td class="mono">${esc(c.trust_score)}</td><td class="mono">$${esc(c.effective_limit)}</td></tr>`).join("");
          return `<div class="muted">Role: <strong>${esc(d.role)}</strong> | Required: <span class="mono">$${esc(d.required_amount ?? "N/A")}</span></div>${renderTable(["Agent", "Decision", "Reason", "Trust", "Eff. Limit"], rows)}`;
        }).join("")
      : `<p class="muted">No discovery rounds recorded.</p>`;

    const attHtml = (task.attempts || []).length
      ? renderTable(["#", "Role", "Agent", "Status", "Failure Reason"], task.attempts.map((a) => `<tr><td class="mono">${esc(a.attempt_id)}</td><td>${esc(a.role)}</td><td class="mono">${esc(a.agent_id)}</td><td>${pill(a.status, tone(a.status))}</td><td>${esc(a.failure_reason || "")}</td></tr>`).join(""))
      : `<p class="muted">No attempts yet.</p>`;

    const v = task.verification;
    const verifHtml = v
      ? `<p>${pill(v.verdict, tone(v.verdict))} <span class="muted">math_ok=${esc(v.math_ok)}, vendor_known=${esc(v.vendor_known)}, vendor_match=${esc(v.vendor_match)}</span></p>${(v.reasons || []).length ? `<p class="muted">Reasons: ${esc(v.reasons.join("; "))}</p>` : ""}`
      : `<p class="muted">Not verified yet.</p>`;

    box.innerHTML = `
      <div class="section-head">
        <div><strong class="mono">${esc(task.task_id)}</strong> ${pill(task.status, tone(task.status))} ${task.final_verdict ? pill(task.final_verdict, tone(task.final_verdict)) : ""}</div>
        <span class="muted mono">Declared: ${task.declared_amount ? "$" + esc(task.declared_amount) : "missing"}</span>
      </div>
      ${task.reason ? `<p class="muted">Reason: ${esc(task.reason)}</p>` : ""}
      <h3>Discovery Decisions</h3>${discHtml}
      <h3>Attempts</h3>${attHtml}
      <h3>Verification</h3>${verifHtml}
      <h3>Extracted Invoice</h3>${task.extracted ? `<pre class="code-block">${esc(JSON.stringify(task.extracted, null, 2))}</pre>` : `<p class="muted">No accepted extraction.</p>`}
    `;
  }

  function renderAttackResult(rep) {
    const ids = [...new Set([...Object.keys(rep.before || {}), ...Object.keys(rep.after || {})])].sort();
    const rows = ids.map((id) => {
      const b = rep.before?.[id];
      const a = rep.after?.[id];
      return `<tr><td class="mono">${esc(id)}</td><td class="mono">${b ? `${esc(b.trust_score)} (${esc(b.status)})` : "not enrolled"}</td><td class="mono">${a ? `${esc(a.trust_score)} (${esc(a.status)})` : "-"}</td></tr>`;
    }).join("");
    const scens = (rep.scenarios || []).map((s) => `<div class="scenario-item">
      <div>${pill(s.passed ? "PASS" : "FAIL", s.passed ? "green" : "red")} <strong>${esc(s.name)}</strong></div>
      <div>${esc(s.attempted)}</div>
      <div class="muted">Reputation: ${esc(s.reputation_change)}</div>
      <div class="muted mono">Response: ${esc(JSON.stringify(s.response))}</div>
    </div>`).join("");

    $("attack-result").innerHTML = `
      <div class="section-head"><strong class="mono">${esc(rep.attack)}</strong>${pill(rep.passed ? "PASS" : "FAIL", rep.passed ? "green" : "red")}</div>
      <p>${esc(rep.summary)}</p>${renderTable(["Agent", "Before", "After"], rows)}${scens}
    `;
  }

  async function loadState(preferTaskId = null) {
    state = await api("/admin/state");
    const p = state.policy;
    $("policy-badges").innerHTML = [
      `Quarantine < ${p.quarantine_threshold}`, `Reward +${p.verified_task_reward}`,
      `Bad Work ${p.inaccurate_extraction_penalty}`, `Impersonation ${p.impersonation_penalty}`, `Review Abuse ${p.review_abuse_penalty}`,
    ].map((t) => pill(t)).join("");
    renderAgents(state.agents);
    $("vendors-tbody").innerHTML = state.vendors.map((v) => `<tr><td>${esc(v.vendor_name)}</td><td class="mono">${esc(v.approved_bank_account)}</td></tr>`).join("");
    renderSamples(state.samples);

    if (preferTaskId) selectedTaskId = preferTaskId;
    if (!selectedTaskId && state.tasks.length) selectedTaskId = state.tasks[0].task_id;
    $("task-pills").innerHTML = state.tasks.length
      ? state.tasks.slice(0, 8).map((t) => `<button type="button" class="pill pill-btn mono${t.task_id === selectedTaskId ? " active" : ""}" data-task-id="${esc(t.task_id)}">${esc(t.task_id)} (${esc(t.final_verdict || t.status)})</button>`).join("")
      : `<span class="muted">None yet</span>`;
    renderTaskTrace(state.tasks.find((t) => t.task_id === selectedTaskId) || null);
    $("audit-tbody").innerHTML = [...state.audit].reverse().map((e) => `<tr>
      <td class="mono">${esc(e.seq)}</td>
      <td class="mono">${esc(String(e.timestamp || "").replace("T", " ").slice(0, 19))}</td>
      <td class="mono">${esc(e.event_type)}</td>
      <td class="mono">${esc(e.actor_id || "-")}</td>
      <td class="mono">${esc(e.task_id || "-")}</td>
      <td class="mono">${esc(String(e.entry_hash || "").slice(0, 12))}</td>
      <td class="mono">${esc(JSON.stringify(e.details || {}))}</td>
    </tr>`).join("");
  }

  function stopPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
    $("poll-status").textContent = "";
  }

  function startPolling(taskId) {
    stopPolling();
    selectedTaskId = taskId;
    let pollErrors = 0;
    const MAX_POLL_ERRORS = 3;
    $("poll-status").textContent = `Polling ${taskId}...`;
    pollTimer = setInterval(async () => {
      try {
        const task = await api(`/admin/tasks/${encodeURIComponent(taskId)}`);
        pollErrors = 0;
        await loadState(taskId);
        renderTaskTrace(task);
        if (TERMINAL.has(task.status)) {
          stopPolling();
          showBanner(`Async task ${taskId} finished (${task.status}).`, "info");
        }
      } catch (err) {
        pollErrors += 1;
        if (err?.status || pollErrors >= MAX_POLL_ERRORS) {
          stopPolling();
          showBanner(`Polling failed for ${taskId}: ${err?.message || "network error"}`, "error");
        } else {
          $("poll-status").textContent = `Polling ${taskId} (retry ${pollErrors}/${MAX_POLL_ERRORS})...`;
        }
      }
    }, 400);
  }

  async function runTask(runAsync) {
    clearBanner();
    const delay = Number($("step-delay").value) || 0;
    let res;
    try {
      res = await api("/admin/tasks/run", {
        method: "POST",
        body: { raw_invoice: $("invoice-text").value, step_delay: delay, run_async: runAsync },
      });
    } catch (_) {
      return;
    }
    if (res.status === "blocked" || (runAsync && !res.started)) {
      await loadState(res.task_id || null);
      showBanner(`Task intake blocked: ${res.reason || "rejected"}`, "error");
      return;
    }
    if (runAsync && res.started && res.task_id) {
      showBanner(`Started ${res.task_id} (delay ${delay}s). Pause any active agent now to test failover.`, "info");
      await loadState(res.task_id);
      startPolling(res.task_id);
    } else {
      await loadState(res.task_id || null);
      if (res.status === "manual_triage") showBanner(`Task routed to manual_triage: ${res.reason || "invalid DECLARED_AMOUNT"}`, "error");
    }
  }

  $("banner-close").addEventListener("click", clearBanner);
  $("sample-select").addEventListener("change", (e) => {
    if (state?.samples?.[e.target.value]) $("invoice-text").value = state.samples[e.target.value];
  });
  $("btn-run-sync").addEventListener("click", () => runTask(false));
  $("btn-run-async").addEventListener("click", () => runTask(true));

  $("btn-reset").addEventListener("click", async () => {
    stopPolling();
    clearBanner();
    await api("/admin/reset", { method: "POST" });
    selectedTaskId = null;
    $("attack-result").innerHTML = `<p class="muted">Select an attack to run from a clean reset state and view before/after trust results.</p>`;
    $("audit-status").className = "audit-status hidden";
    await loadState();
    showBanner("Demo reset to clean seeded state.", "info");
  });

  $("agents-tbody").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-agent]");
    if (!btn) return;
    const { agent, status } = btn.dataset;
    let reason = `Admin set ${status}`;
    if (status === "paused" || status === "quarantined") {
      const entered = window.prompt(`Reason for setting ${agent} to ${status}:`, reason);
      if (entered === null) return;
      reason = entered.trim() || reason;
    }
    const res = await api(`/admin/agents/${encodeURIComponent(agent)}/status`, { method: "POST", body: { status, reason } });
    await loadState(selectedTaskId);
    showBanner(`${agent} -> ${status} (revoked attempts: ${res.revoked_attempts}).`, "info");
  });

  $("enroll-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearBanner();
    const fd = new FormData(e.target);
    const csv = (k) => String(fd.get(k) || "").split(",").map((x) => x.trim()).filter(Boolean);
    const trust = String(fd.get("trust_score") || "").trim();
    const body = {
      agent_id: String(fd.get("agent_id") || "").trim(),
      owner_id: String(fd.get("owner_id") || "").trim(),
      capabilities: csv("capabilities"),
      permissions: csv("permissions"),
      permanent_max_amount_scope: String(fd.get("permanent_max_amount_scope") || "10000.00").trim(),
      trust_score: trust ? Number(trust) : null,
    };
    await api("/admin/agents", { method: "POST", body });
    e.target.reset();
    await loadState(selectedTaskId);
    showBanner(`Enrolled ${body.agent_id}.`, "info");
  });

  $("task-pills").addEventListener("click", async (e) => {
    const btn = e.target.closest("button[data-task-id]");
    if (!btn) return;
    selectedTaskId = btn.dataset.taskId;
    await loadState(selectedTaskId);
  });

  document.querySelectorAll("button[data-attack]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      stopPolling();
      clearBanner();
      btn.disabled = true;
      try {
        renderAttackResult(await api(`/admin/attacks/${btn.dataset.attack}`, { method: "POST" }));
        selectedTaskId = null;
        await loadState();
      } finally { btn.disabled = false; }
    });
  });

  $("btn-verify-audit").addEventListener("click", async () => {
    const res = await api("/admin/audit/verify", { method: "POST" });
    $("audit-status").className = "audit-status";
    $("audit-status").innerHTML = `${pill(res.valid ? "CHAIN VALID" : "CHAIN BROKEN", res.valid ? "green" : "red")} <span class="muted">Checked ${esc(res.checked)} main audit_log rows.${res.reason ? " " + esc(res.reason) : ""}</span>`;
  });

  $("btn-tamper-demo").addEventListener("click", async () => {
    const res = await api("/admin/audit/tamper-demo", { method: "POST" });
    const demoDetected = res.after_demo?.valid === false;
    const mainIntact = res.main_audit_log?.valid === true;
    $("audit-status").className = "audit-status";
    $("audit-status").innerHTML = `
      <div>${pill(demoDetected ? "TAMPER DETECTED IN DEMO TABLE" : "NO TAMPER DETECTED IN DEMO TABLE", demoDetected ? "red" : "amber")} ${pill(mainIntact ? "MAIN LOG INTACT" : "MAIN LOG BROKEN", mainIntact ? "green" : "red")}</div>
      <div class="muted">Cloned ${esc(res.cloned_rows)} rows to <span class="mono">audit_log_tamper_demo</span> &rarr; altered seq <span class="mono">${esc(res.tampered.seq)}</span> (${esc(res.tampered.old_event_type)} &rarr; ${esc(res.tampered.new_event_type)}).</div>
      <div class="muted">Demo verify before: ${esc(res.before_demo.valid)} | after: ${esc(res.after_demo.valid)} (${esc(res.after_demo.reason)}). Main audit_log (${esc(res.main_audit_log.checked)} rows): valid=${esc(res.main_audit_log.valid)}.</div>
    `;
  });

  loadState().catch(() => {});
})();
