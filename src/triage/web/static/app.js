// Browser helper script for the Evidence Viewer drawer, case tabs, and printable reports.
(function () {
  function getDrawer() {
    return document.getElementById("evidence-drawer");
  }

  window.openEvidenceDrawer = async function (eventId) {
    const backdrop = getDrawer();
    const body = document.getElementById("evidence-drawer-body");
    if (!backdrop || !body) return;

    body.innerHTML = '<p style="color: var(--muted);">Loading log evidence #' + eventId + "...</p>";
    backdrop.classList.add("open");

    try {
      const resp = await fetch("/evidence/" + encodeURIComponent(eventId), {
        headers: { "X-Requested-With": "fetch" }
      });
      if (!resp.ok) {
        body.innerHTML =
          '<div class="alert-banner banner-err">Failed to load event #' +
          eventId +
          " (HTTP " +
          resp.status +
          ").</div>";
        return;
      }
      body.innerHTML = await resp.text();
    } catch (err) {
      body.innerHTML = '<div class="alert-banner banner-err">Network error loading evidence.</div>';
    }
  };

  window.closeEvidenceDrawer = function () {
    const backdrop = getDrawer();
    if (backdrop) backdrop.classList.remove("open");
  };

  window.switchTab = function (tabName) {
    document.querySelectorAll("[data-tab-btn]").forEach(function (btn) {
      btn.classList.toggle("active", btn.getAttribute("data-tab-btn") === tabName);
    });
    document.querySelectorAll("[data-tab-panel]").forEach(function (panel) {
      panel.classList.toggle("hidden", panel.getAttribute("data-tab-panel") !== tabName);
    });
  };

  document.addEventListener("click", function (ev) {
    const evBtn = ev.target.closest("[data-evidence-id]");
    if (evBtn) {
      const eid = evBtn.getAttribute("data-evidence-id");
      if (eid) window.openEvidenceDrawer(eid);
      return;
    }
    const tabBtn = ev.target.closest("[data-tab-btn]");
    if (tabBtn) {
      const tab = tabBtn.getAttribute("data-tab-btn");
      if (tab) window.switchTab(tab);
      return;
    }
    if (ev.target.closest("[data-drawer-close]") || ev.target.id === "evidence-drawer") {
      window.closeEvidenceDrawer();
      return;
    }
    if (ev.target.closest("[data-print-btn]")) {
      window.print();
    }
  });

  document.addEventListener("change", function (ev) {
    const el = ev.target.closest("[data-auto-submit]");
    if (el && el.form) {
      el.form.submit();
    }
  });

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") {
      window.closeEvidenceDrawer();
    }
  });
})();
