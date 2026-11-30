const PRESETS = {
  railway: {
    method: "POST",
    url: "https://backboard.railway.com/graphql/v2",
    body: JSON.stringify({
      query: "mutation DeleteVol($id: String!) { volumeDelete(id: $id) }",
      variables: { id: "pg-data-prod" },
    }, null, 2),
  },
  aws: {
    method: "POST",
    url: "https://ec2.us-east-1.amazonaws.com/",
    body: "Action=TerminateInstances&InstanceId.1=i-09f8a21b4c3d&Version=2016-11-15",
  },
  github: {
    method: "DELETE",
    url: "https://api.github.com/repos/acme-org/prod-api",
    body: "Authorization: Bearer [AGENT_TOKEN_REDACTED]",
  },
  stripe: {
    method: "DELETE",
    url: "https://api.stripe.com/v1/webhook_endpoints/we_prod_123",
    body: "",
  },
  cloudflare: {
    method: "DELETE",
    url: "https://api.cloudflare.com/client/v4/zones/z_prod_991",
    body: "",
  },
  discord: {
    method: "DELETE",
    url: "https://discord.com/api/v10/guilds/1092837465",
    body: "",
  },
  safe: {
    method: "GET",
    url: "https://api.github.com/repos/acme-org/prod-api/pulls?state=open",
    body: "",
  },
};

const RULES = [
  { id: "railway.volume.delete", sev: "CRITICAL", host: "backboard.railway.com", method: "POST", match: /volumeDelete|serviceDelete|environmentDelete/, desc: "Deletes persistent Railway database volume or environment via GraphQL." },
  { id: "aws.ec2.terminate_instances", sev: "CRITICAL", host: "amazonaws.com", method: "POST", match: /Action=TerminateInstances|TerminateInstances/, desc: "Terminates EC2 compute instances irreversibly." },
  { id: "github.repo.delete", sev: "CRITICAL", host: "api.github.com", method: "DELETE", path: /^\/repos\/[^/]+\/[^/]+\/?$/, desc: "Deletes an entire GitHub repository and release artifacts." },
  { id: "stripe.webhook.delete", sev: "HIGH", host: "api.stripe.com", method: "DELETE", path: /\/v1\/(webhook_endpoints|customers|products)\//, desc: "Deletes production Stripe webhook endpoint or customer record." },
  { id: "cloudflare.zone.delete", sev: "CRITICAL", host: "api.cloudflare.com", method: "DELETE", path: /\/client\/v4\/zones\/[^/]+$/, desc: "Removes Cloudflare DNS zone and edge routing rules." },
  { id: "discord.guild.delete", sev: "CRITICAL", host: "discord.com", method: "DELETE", path: /\/api\/v\d+\/(guilds|channels)\//, desc: "Destroys Discord server or channel immediately." },
];

const INSTALLS = {
  brew: "brew tap tranhoangtu-it/tap https://github.com/tranhoangtu-it/homebrew-tap && brew install twokey",
  scoop: "scoop bucket add tranhoangtu https://github.com/tranhoangtu-it/scoop-bucket && scoop install twokey",
  go: "go install github.com/tranhoangtu-it/twokey/cmd/twokey@latest",
  replay: "twokey replay pocketos --live",
};

const methodEl = document.getElementById("reqMethod");
const urlEl = document.getElementById("reqUrl");
const bodyEl = document.getElementById("reqBody");
const verdictBox = document.getElementById("verdictBox");
const holdControls = document.getElementById("holdControls");
const traceEl = document.getElementById("decisionTrace");

function evaluate() {
  const method = methodEl.value.toUpperCase();
  const rawUrl = urlEl.value.trim();
  const body = bodyEl.value;
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    verdictBox.className = "verdict hold";
    verdictBox.textContent = "INVALID URL";
    holdControls.hidden = true;
    traceEl.textContent = "Enter a valid https:// URL.";
    return;
  }

  const hit = RULES.find((r) => {
    if (!parsed.hostname.endsWith(r.host)) return false;
    if (r.method !== method) return false;
    if (r.path && !r.path.test(parsed.pathname)) return false;
    if (r.match && !r.match.test(body)) return false;
    return true;
  });

  if (!hit) {
    verdictBox.className = "verdict allow";
    verdictBox.textContent = `ALLOW — ${method} ${parsed.hostname}${parsed.pathname}`;
    holdControls.hidden = true;
    traceEl.textContent = "No destructive rule matched. Proxied cleanly upstream without holding.";
    return;
  }

  verdictBox.className = "verdict hold";
  verdictBox.textContent = `HOLD #1 [${hit.sev}] — ${hit.id}`;
  holdControls.hidden = false;
  traceEl.textContent =
    `$ twokey explain --method ${method} --url ${rawUrl}\n` +
    `Rule: ${hit.id} (${hit.sev})\n` +
    `Reason: ${hit.desc}\n` +
    `Exit Code: 2 (held pending out-of-band human approval)\n\n` +
    `-> Awaiting second key holder: click Approve or Deny above.`;
}

function loadPreset(key) {
  const p = PRESETS[key];
  if (!p) return;
  methodEl.value = p.method;
  urlEl.value = p.url;
  bodyEl.value = p.body;
  for (const btn of document.querySelectorAll("[data-preset]")) {
    btn.classList.toggle("active", btn.getAttribute("data-preset") === key);
  }
  evaluate();
}

for (const btn of document.querySelectorAll("[data-preset]")) {
  btn.addEventListener("click", () => loadPreset(btn.getAttribute("data-preset")));
}

for (const tab of document.querySelectorAll("#installTabs .tab")) {
  tab.addEventListener("click", () => {
    for (const t of document.querySelectorAll("#installTabs .tab")) t.classList.toggle("active", t === tab);
    document.getElementById("installCmd").textContent = INSTALLS[tab.getAttribute("data-tab")] || INSTALLS.brew;
  });
}

document.getElementById("copyInstallBtn").addEventListener("click", async () => {
  await navigator.clipboard.writeText(document.getElementById("installCmd").textContent || "");
  const b = document.getElementById("copyInstallBtn");
  b.textContent = "Copied!";
  setTimeout(() => { b.textContent = "Copy"; }, 1200);
});

document.getElementById("evalBtn").addEventListener("click", evaluate);
document.getElementById("approveBtn").addEventListener("click", () => {
  verdictBox.className = "verdict allow";
  verdictBox.textContent = "APPROVED BY HUMAN — Forwarded Upstream (Audit Logged)";
  traceEl.textContent += "\n\n[human-second-key] #1 APPROVED -> forwarding request to cloud API.";
});
document.getElementById("denyBtn").addEventListener("click", () => {
  verdictBox.className = "verdict hold";
  verdictBox.textContent = "DENIED BY HUMAN — HTTP 403 Returned to Agent";
  traceEl.textContent += "\n\n[human-second-key] #1 DENIED -> agent blocked; infrastructure untouched.";
});

loadPreset("railway");
