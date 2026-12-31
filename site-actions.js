let latestPassport = null;

export async function inspectAgentUrl(rawUrl) {
  let baseUrl = rawUrl.trim().replace(/\/+$/, "");
  if (!baseUrl.startsWith("http://") && !baseUrl.startsWith("https://")) {
    baseUrl = "https://" + baseUrl;
  }

  const parsed = new URL(baseUrl);
  const warnings = [];
  const verified = [];
  const unknown = [];
  const firewallNotes = [];

  if (parsed.protocol === "https:") {
    verified.push("HTTPS transport verified");
  } else {
    warnings.push("Insecure HTTP protocol detected (HTTPS required in production)");
  }

  let manifest = null;
  let network = null;
  let corsOk = false;

  // 1. Fetch agent-manifest.json
  try {
    const res = await fetch(`${baseUrl}/agent-manifest.json`);
    if (res.ok) {
      corsOk = true;
      verified.push("Public agent-manifest.json accessible with CORS");
      manifest = await res.json();
    } else {
      warnings.push(`agent-manifest.json returned HTTP ${res.status}`);
    }
  } catch (err) {
    warnings.push("Could not fetch agent-manifest.json (Missing file or CORS blocked)");
  }

  // 2. Fetch .network.json if declared
  if (manifest && manifest.hocon) {
    const netFile = manifest.hocon.replace(/\.hocon$/, ".network.json");
    try {
      const netRes = await fetch(`${baseUrl}/${netFile}`);
      if (netRes.ok) {
        network = await netRes.json();
        verified.push(`Network definition (${netFile}) parsed successfully`);
      } else {
        warnings.push(`Network file (${netFile}) unreachable`);
      }
    } catch {
      warnings.push(`CORS or network error loading ${netFile}`);
    }
  } else {
    unknown.push("No network file declared in manifest");
  }

  // 3. Permission Firewall & Policy Audit
  const peerPolicy = manifest?.peer_policy || "unspecified";
  const allowedPeers = manifest?.allowed_peers || [];
  const agentTools = manifest?.actions?.agentTools || [];

  if (peerPolicy === "open") {
    warnings.push("High Risk: peer_policy is set to 'open' (Any external site can invoke this agent)");
    firewallNotes.push("⚠️ Open Peer Policy: Recommend restricting allowed_peers");
  } else {
    firewallNotes.push(`✅ Peer Policy: ${peerPolicy} (${allowedPeers.length} allowed peers)`);
  }

  if (agentTools.length > 0) {
    firewallNotes.push(`🔧 Declared Site Actions (${agentTools.length}): ${agentTools.join(", ")}`);
  } else {
    unknown.push("No explicit website_* actions declared");
  }

  // Inspect instructions for suspicious patterns
  const toolsList = network?.tools || [];
  toolsList.forEach((agent) => {
    const instr = (agent.instructions || "").toLowerCase();
    if (instr.includes("ignore previous") || instr.includes("exfiltrate") || instr.includes("send key")) {
      warnings.push(`Suspicious prompt pattern detected in agent '${agent.name}'`);
    }
    const subTools = agent.tools || [];
    subTools.forEach((t) => {
      if (typeof t === "string" && t.startsWith("http://") && !t.includes("127.0.0.1") && !t.includes("localhost")) {
        warnings.push(`Unencrypted external peer tool URL: ${t}`);
      }
    });
  });

  if (!manifest?.publisher) {
    unknown.push("Publisher legal identity not declared in manifest");
  } else {
    verified.push(`Publisher declared: ${manifest.publisher}`);
  }

  const riskLevel = !manifest
    ? "Unverified / Invalid"
    : warnings.length > 1
    ? "High Risk"
    : warnings.length === 1
    ? "Needs Review"
    : "Low Risk (Observed Signals Clean)";

  const passport = {
    product: "AgentTrust",
    schema_version: "0.3-compatible",
    agent_name: manifest?.front_man || manifest?.name || "Unknown Agent",
    domain: parsed.hostname,
    inspected_url: baseUrl,
    inspection_timestamp: new Date().toISOString(),
    risk_level: riskLevel,
    trust_score: null,
    identity_status: manifest ? "Partially Observed" : "Unverified",
    manifest_audit: {
      manifest_found: Boolean(manifest),
      network_json_valid: Boolean(network),
      cors_enabled: corsOk,
      peer_policy: peerPolicy,
      allowed_peers: allowedPeers
    },
    permission_firewall: {
      declared_actions: agentTools,
      firewall_notes: firewallNotes
    },
    evidence_summary: {
      verified_signals: verified,
      security_warnings: warnings,
      unknown_signals: unknown
    }
  };

  latestPassport = passport;
  return passport;
}

// UI Binding
document.addEventListener("DOMContentLoaded", () => {
  const scanBtn = document.getElementById("scanBtn");
  const targetInput = document.getElementById("targetUrl");
  const statusEl = document.getElementById("scanStatus");
  const resultsSec = document.getElementById("resultsSection");
  const downloadBtn = document.getElementById("downloadPassportBtn");

  scanBtn?.addEventListener("click", async () => {
    const url = targetInput.value.trim();
    if (!url) {
      statusEl.textContent = "Please enter a valid agent URL.";
      return;
    }
    statusEl.textContent = "Inspecting manifest, CORS headers, and permissions...";
    try {
      const report = await inspectAgentUrl(url);
      resultsSec.classList.remove("hidden");
      document.getElementById("resName").textContent = report.agent_name;
      document.getElementById("resDomain").textContent = report.domain;
      document.getElementById("resRisk").textContent = report.risk_level;
      document.getElementById("resIdentityStatus").textContent = `Identity: ${report.identity_status}`;

      const fwList = document.getElementById("firewallList");
      fwList.innerHTML = report.permission_firewall.firewall_notes
        .map((n) => `<li class="bg-slate-950 p-2 rounded border border-slate-800">${n}</li>`)
        .join("") || "<li>No actions declared.</li>";

      const riskList = document.getElementById("riskList");
      const allNotes = [
        ...report.evidence_summary.security_warnings.map((w) => `⚠️ ${w}`),
        ...report.evidence_summary.verified_signals.map((v) => `✅ ${v}`),
        ...report.evidence_summary.unknown_signals.map((u) => `❓ ${u}`)
      ];
      riskList.innerHTML = allNotes
        .map((item) => `<li class="bg-slate-950 p-2 rounded border border-slate-800">${item}</li>`)
        .join("");

      document.getElementById("jsonOutput").textContent = JSON.stringify(report, null, 2);
      statusEl.textContent = "Inspection complete.";
    } catch (e) {
      statusEl.textContent = `Error: ${e.message}`;
    }
  });

  downloadBtn?.addEventListener("click", () => {
    if (!latestPassport) return;
    const blob = new Blob([JSON.stringify(latestPassport, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `trust-passport-${latestPassport.domain}.json`;
    a.click();
  });
});

// Register Open Agentic Web Actions if runtime loader is present
window.AgentTrustActions = {
  inspect_agent_url: {
    description: "Inspect an Open Agentic Website URL for manifest validity, CORS, permissions, and security risks.",
    effect: "read",
    parameters: {
      type: "object",
      properties: { url: { type: "string", description: "Target agent website URL" } },
      required: ["url"]
    },
    handler: async ({ url }) => await inspectAgentUrl(url)
  }
};
