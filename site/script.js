const areaContent = {
  a: {
    kicker: "AREA A / VERSION RISK",
    description: "Inventory MCP servers, identify outdated or risky versions, and surface services that might otherwise stay off the radar.",
    output: "Version inventory + findings"
  },
  b: {
    kicker: "AREA B / TENANT AUTHORIZATION",
    description: "Test caller identity, tenant boundaries, and JSON-RPC tool policies so access decisions follow the request—not just the HTTP path.",
    output: "Tenant-aware policy + probes"
  },
  c: {
    kicker: "AREA C / OAUTH DCR",
    description: "Review dynamic client registration, registration keys, redirect validation, and metadata checks around OAuth-based connections.",
    output: "Registration hardening checks"
  },
  d: {
    kicker: "AREA D / SUPPLY-CHAIN INTEGRITY",
    description: "Expose floating versions, runtime installs, unpinned runners, and untrusted registries across the agent toolchain.",
    output: "Pinned runner + image controls"
  },
  e: {
    kicker: "AREA E / TOOL-SCHEMA INTEGRITY",
    description: "Hash tool descriptions, compare schema changes, and put reviewable integrity checks into the delivery pipeline.",
    output: "SHA-256 lock + schema diff"
  },
  f: {
    kicker: "AREA F / CREDENTIALS & LOGGING",
    description: "Replace overbroad shared access with scoped credentials and make each tool decision attributable in structured audit logs.",
    output: "Least privilege + audit trail"
  }
};

const tabs = [...document.querySelectorAll(".coverage-tab")];
const detail = document.querySelector("#coverage-detail");

function selectArea(tab, moveFocus = false) {
  const content = areaContent[tab.dataset.area];
  if (!content) return;

  tabs.forEach((item) => {
    const active = item === tab;
    item.classList.toggle("is-active", active);
    item.setAttribute("aria-selected", String(active));
    item.tabIndex = active ? 0 : -1;
  });
  detail.setAttribute("aria-labelledby", tab.id);
  detail.querySelector(".detail-kicker").textContent = content.kicker;
  detail.querySelector("p").textContent = content.description;
  detail.querySelector(".detail-output b").textContent = content.output;
  if (moveFocus) tab.focus();
}

tabs.forEach((tab, index) => {
  tab.addEventListener("click", () => selectArea(tab));
  tab.addEventListener("keydown", (event) => {
    let nextIndex;
    if (event.key === "ArrowDown" || event.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
    if (event.key === "ArrowUp" || event.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
    if (nextIndex === undefined) return;
    event.preventDefault();
    selectArea(tabs[nextIndex], true);
  });
});
