"use client";

import { useEffect, useState } from "react";

type RiskLevel = "SAFE" | "SUSPICIOUS" | "MALICIOUS";
type ThreatType =
  | "Trusted"
  | "Keyword Risk"
  | "Shortened URL"
  | "IP Address"
  | "Blacklisted Domain"
  | "Redirect Risk";

type ScanResult = {
  id: string;
  url: string;
  domain: string;
  risk: RiskLevel;
  threatType: ThreatType;
  confidence: number;
  score: number;
  reasons: string[];
  redirectChain: string[];
  insights: string[];
  scannedAt: string;
};

const suspiciousKeywords = [
  "login",
  "verify",
  "secure",
  "update",
  "account",
  "wallet",
  "banking",
  "free",
  "gift",
  "bonus",
  "claim",
  "reset"
];

const shortenedHosts = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "shorturl.at", "rebrand.ly"];
const trustedDomains = [
  "google.com",
  "microsoft.com",
  "paypal.com",
  "apple.com",
  "amazon.com",
  "instagram.com",
  "facebook.com",
  "netflix.com",
  "openai.com",
  "github.com"
];
const blacklistedDomains = [
  "malware-download.net",
  "phish-login-alert.com",
  "security-check-auth.net",
  "free-crypto-bonus.xyz"
];

const starterResults: ScanResult[] = [
  {
    id: "seed-1",
    url: "https://accounts-gooogle.com/verify-login",
    domain: "accounts-gooogle.com",
    risk: "MALICIOUS",
    threatType: "Keyword Risk",
    confidence: 96,
    score: 91,
    reasons: [
      "Domain imitates a known brand with character substitution.",
      "Path contains credential-focused phishing keywords.",
      "HTTPS alone does not reduce risk because brand mismatch is severe."
    ],
    redirectChain: ["accounts-gooogle.com", "security-check-auth.net"],
    insights: ["WHOIS age likely low", "Credential harvesting pattern detected", "Immediate user warning required"],
    scannedAt: "2026-04-09 17:10"
  },
  {
    id: "seed-2",
    url: "https://bit.ly/4securebonus",
    domain: "bit.ly",
    risk: "SUSPICIOUS",
    threatType: "Shortened URL",
    confidence: 74,
    score: 62,
    reasons: [
      "Shortened URL hides final destination.",
      "Marketing-style keyword combination often appears in scam campaigns."
    ],
    redirectChain: ["bit.ly", "promo-access-offer.net"],
    insights: ["Destination should be expanded before open", "Manual review recommended"],
    scannedAt: "2026-04-09 16:48"
  },
  {
    id: "seed-3",
    url: "https://openai.com",
    domain: "openai.com",
    risk: "SAFE",
    threatType: "Trusted",
    confidence: 92,
    score: 10,
    reasons: ["Trusted-looking domain structure with no strong phishing indicators."],
    redirectChain: ["openai.com"],
    insights: ["Low lexical risk", "No suspicious keyword combination"],
    scannedAt: "2026-04-09 16:02"
  }
];

function normalizeUrl(input: string) {
  const trimmed = input.trim();
  if (!trimmed) {
    return null;
  }

  const withProtocol = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  try {
    return new URL(withProtocol);
  } catch {
    return null;
  }
}

function analyzeUrl(rawUrl: string): ScanResult | null {
  const parsed = normalizeUrl(rawUrl);
  if (!parsed) {
    return null;
  }

  const hostname = parsed.hostname.toLowerCase();
  const full = parsed.href.toLowerCase();
  const parts = hostname.split(".");
  const reasons: string[] = [];
  const insights: string[] = [];
  const redirects = [hostname];
  let score = 0;
  let threatType: ThreatType = "Trusted";

  const registrableDomain = parts.slice(-2).join(".");
  const isTrusted = trustedDomains.includes(registrableDomain);
  const isBlacklisted = blacklistedDomains.includes(registrableDomain) || blacklistedDomains.includes(hostname);
  const hasHttps = parsed.protocol === "https:";
  const dotCount = (hostname.match(/\./g) || []).length;
  const domainPart = hostname.replace(/\./g, "");
  const hasNumbersInDomain = /\d/.test(domainPart);
  const hasHyphenInDomain = hostname.includes("-");
  const hasIpHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
  const matchedKeywords = ["login", "verify", "secure", "update", "bank"].filter((keyword) => full.includes(keyword));
  const hasMultipleRedirects =
    ["redirect", "redirect_uri", "url=", "target=", "continue=", "return="].filter((keyword) => full.includes(keyword))
      .length >= 2;

  if (hasHttps) {
    score -= 2;
    reasons.push("HTTPS present (-2).");
  }

  if (isTrusted) {
    score -= 3;
    threatType = "Trusted";
    reasons.push("Trusted domain detected (-3).");
  }

  if (full.length > 75) {
    score += 2;
    reasons.push("URL length greater than 75 characters (+2).");
  }

  if (dotCount > 3) {
    score += 2;
    reasons.push("More than 3 dots in the hostname (+2).");
  }

  if (hasHyphenInDomain) {
    score += 1;
    reasons.push("Hyphen found in domain (+1).");
  }

  if (hasNumbersInDomain) {
    score += 1;
    reasons.push("Numbers found in domain (+1).");
  }

  if (shortenedHosts.includes(hostname)) {
    score += 3;
    threatType = "Shortened URL";
    reasons.push("URL shortener detected (+3).");
    redirects.push("hidden-destination");
  }

  if (full.includes("@")) {
    score += 5;
    reasons.push("Contains '@' symbol (+5).");
  }

  if (hasIpHost) {
    score += 5;
    threatType = "IP Address";
    reasons.push("Uses an IP address instead of a domain (+5).");
  }

  if (matchedKeywords.length > 0) {
    score += matchedKeywords.length * 2;
    threatType = "Keyword Risk";
    reasons.push(`Sensitive keywords detected: ${matchedKeywords.join(", ")} (+${matchedKeywords.length * 2}).`);
    insights.push("Keyword pattern suggests login or verification bait.");
  }

  if (hasMultipleRedirects) {
    score += 4;
    threatType = "Redirect Risk";
    reasons.push("Multiple redirect indicators detected (+4).");
    redirects.push("redirect-hop-1", "redirect-hop-2");
  }

  if (isBlacklisted) {
    score += 10;
    threatType = "Blacklisted Domain";
    reasons.push("Domain matches blacklist entry (+10).");
    insights.push("Known malicious infrastructure match.");
  }

  let risk: RiskLevel = "SAFE";
  if (score >= 1 && score <= 5) {
    risk = "SUSPICIOUS";
  } else if (score > 5) {
    risk = "MALICIOUS";
  }

  if (reasons.length === 0) {
    reasons.push("No scoring rules were triggered.");
    insights.push("URL appears low risk under the current scoring rubric.");
  }

  return {
    id: `${hostname}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
    url: parsed.href,
    domain: hostname,
    risk,
    threatType,
    confidence: Math.max(55, Math.min(98, score + 12)),
    score,
    reasons,
    redirectChain: redirects,
    insights,
    scannedAt: new Intl.DateTimeFormat("en-IN", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false
    }).format(new Date())
  };
}

function badgeClass(risk: RiskLevel) {
  if (risk === "MALICIOUS") return "badge badge-danger";
  if (risk === "SUSPICIOUS") return "badge badge-warn";
  return "badge badge-safe";
}

function threatTypeLabel(result: ScanResult) {
  if (result.risk === "MALICIOUS") {
    return "Phishing";
  }

  if (result.risk === "SUSPICIOUS") {
    return "Suspicious";
  }

  return "Safe";
}

function analyzePanelClass(result: ScanResult | null) {
  if (!result) {
    return "hero-panel analyze-panel";
  }

  if (result.risk === "SAFE") {
    return "hero-panel analyze-panel analyze-panel-safe";
  }

  if (result.risk === "SUSPICIOUS") {
    return "hero-panel analyze-panel analyze-panel-suspicious";
  }

  return "hero-panel analyze-panel analyze-panel-malicious";
}

export default function Home() {
  const [theme, setTheme] = useState<"bright" | "dark">("bright");
  const [input, setInput] = useState("");
  const [results, setResults] = useState<ScanResult[]>(starterResults);
  const [selected, setSelected] = useState<ScanResult>(starterResults[0]);
  const [latestAnalysis, setLatestAnalysis] = useState<ScanResult | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [invalidEntries, setInvalidEntries] = useState<string[]>([]);

  const maliciousCount = results.filter((item) => item.risk === "MALICIOUS").length;
  const suspiciousCount = results.filter((item) => item.risk === "SUSPICIOUS").length;
  const safeCount = results.filter((item) => item.risk === "SAFE").length;
  const canOpenLatestUrl = latestAnalysis?.risk === "SAFE";

  useEffect(() => {
    document.body.dataset.theme = theme;

    return () => {
      delete document.body.dataset.theme;
    };
  }, [theme]);

  const handleAnalyze = async () => {
    const entries = input
      .split(/\n|,/)
      .map((item) => item.trim())
      .filter(Boolean);

    if (entries.length === 0) {
      return;
    }

    setIsLoading(true);
    setInvalidEntries([]);

    await new Promise((resolve) => setTimeout(resolve, 1000));

    const analyzed = entries.map((item) => analyzeUrl(item));
    const valid = analyzed.filter((item): item is ScanResult => item !== null);
    const invalid = entries.filter((_, index) => analyzed[index] === null);

    if (valid.length > 0) {
      setResults((current) => [...valid, ...current].slice(0, 12));
      setSelected(valid[0]);
      setLatestAnalysis(valid[0]);
    }

    setInvalidEntries(invalid);
    setIsLoading(false);
  };

  return (
    <main className="shell">
      <section className="top-header">
        <div className="top-header-bar">
          <p className="eyebrow">AI-Powered URL Threat Analysis</p>
          <div className="top-header-actions">
            <span className="panel-status">Heuristic Engine Active</span>
            <button
              type="button"
              className="theme-toggle"
              onClick={() => setTheme((current) => (current === "bright" ? "dark" : "bright"))}
            >
              {theme === "bright" ? "Dark Mode" : "Bright Mode"}
            </button>
          </div>
        </div>
        <h1>Link NeuroGuard</h1>
        <p className="hero-text">
          Frontend dashboard for malicious link detection with batch scanning, explainable scoring,
          recent analysis history, and analyst-style security insights.
        </p>
      </section>

      <section className="analyze-section">
        <div className={analyzePanelClass(latestAnalysis)}>
          <div className="panel-header">
            <div>
              <p className="panel-kicker">Analyze URL</p>
              <h2>Run Threat Detection</h2>
            </div>
            <span className="live-indicator">Live Dashboard</span>
          </div>
          {isLoading ? (
            <div className="scan-loading">
              <div className="loader-ring" aria-hidden="true" />
              <p>Scanning URL and preparing threat result...</p>
            </div>
          ) : latestAnalysis ? (
            <div className="scan-result-card">
              <p className="scan-result-url">{latestAnalysis.url}</p>
              <div className="scan-result-stack">
                <div className="scan-result-row">
                  <span>Status</span>
                  <strong className={latestAnalysis.risk === "MALICIOUS" ? "risk-danger" : latestAnalysis.risk === "SUSPICIOUS" ? "risk-warn" : "risk-safe"}>
                    {latestAnalysis.risk === "SAFE"
                      ? "Safe URL"
                      : latestAnalysis.risk === "SUSPICIOUS"
                        ? "Suspicious URL"
                        : "Malicious URL"}
                  </strong>
                </div>
                <div className="scan-result-row">
                  <span>Threat Type</span>
                  <strong>{threatTypeLabel(latestAnalysis)}</strong>
                </div>
                <div className="scan-result-row">
                  <span>Score</span>
                  <strong>{latestAnalysis.score}/100</strong>
                </div>
                <div className="scan-result-row">
                  <span>Scanned At</span>
                  <strong>{latestAnalysis.scannedAt}</strong>
                </div>
              </div>
              <div className="scan-result-actions">
                <button
                  type="button"
                  className={canOpenLatestUrl ? "open-link-button" : "open-link-button blocked"}
                  disabled={!canOpenLatestUrl}
                  onClick={() => {
                    if (canOpenLatestUrl) {
                      window.open(latestAnalysis.url, "_blank", "noopener,noreferrer");
                    }
                  }}
                >
                  {canOpenLatestUrl ? "Open Safe URL" : "Open Blocked"}
                </button>
                <button
                  type="button"
                  className="secondary-action"
                  onClick={() => {
                    setLatestAnalysis(null);
                    setInput("");
                    setInvalidEntries([]);
                  }}
                >
                  Analyze Another URL
                </button>
              </div>
            </div>
          ) : (
            <>
              <textarea
                value={input}
                onChange={(event) => setInput(event.target.value)}
                placeholder={"Paste one or more URLs.\nExample:\npaypal-login-check.com\nhttps://bit.ly/freegift"}
              />
              <div className="panel-actions">
                <button onClick={handleAnalyze} disabled={isLoading}>
                  {isLoading ? "Analyzing..." : "Analyze URLs"}
                </button>
                <p>Supports single URL scans and batch processing via comma or new line separation.</p>
              </div>
            </>
          )}
          {invalidEntries.length > 0 ? (
            <div className="validation-box">
              <strong>Skipped invalid entries:</strong> {invalidEntries.join(", ")}
            </div>
          ) : null}
        </div>
      </section>

      <section className="hero-stats">
        <div className="stat-card">
          <span>Scans Logged</span>
          <strong>{results.length}</strong>
        </div>
        <div className="stat-card">
          <span>Threats Flagged</span>
          <strong>{maliciousCount + suspiciousCount}</strong>
        </div>
        <div className="stat-card">
          <span>Safe Links</span>
          <strong>{safeCount}</strong>
        </div>
      </section>

      <section className="overview-grid">
        <article className="overview-card danger">
          <span>Malicious</span>
          <strong>{maliciousCount}</strong>
          <p>High-confidence phishing, malware, or impersonation patterns.</p>
        </article>
        <article className="overview-card warn">
          <span>Suspicious</span>
          <strong>{suspiciousCount}</strong>
          <p>Needs caution due to shorteners, redirects, or risky lexical signals.</p>
        </article>
        <article className="overview-card safe">
          <span>Safe</span>
          <strong>{safeCount}</strong>
          <p>No major indicators triggered in the current client-side analysis.</p>
        </article>
        <article className="overview-card neutral">
          <span>Coverage</span>
          <strong>Pattern + Reputation Ready</strong>
          <p>UI is structured to connect a backend ML model, blacklist API, or sandbox service.</p>
        </article>
      </section>

      <section className="content-grid">
        <article className="results-card">
          <div className="section-title">
            <div>
              <p>Results Panel</p>
              <h2>Recent Threat Analysis</h2>
            </div>
            <span className="live-indicator">Live Dashboard</span>
          </div>

          <div className="results-list">
            {results.map((result) => (
              <button
                key={result.id}
                className={`result-row ${selected.id === result.id ? "active" : ""}`}
                onClick={() => setSelected(result)}
              >
                <div>
                  <span className={badgeClass(result.risk)}>{result.risk}</span>
                  <h3>{result.domain}</h3>
                  <p>{result.url}</p>
                </div>
                <div className="result-meta">
                  <strong>{result.confidence}%</strong>
                  <span>{result.threatType}</span>
                </div>
              </button>
            ))}
          </div>
        </article>

        <article className="details-card">
          <div className="section-title">
            <div>
              <p>Explainability Module</p>
              <h2>Threat Breakdown</h2>
            </div>
            <span className={badgeClass(selected.risk)}>{selected.risk}</span>
          </div>

          <div className="detail-grid">
            <div className="detail-box">
              <span>Threat Type</span>
              <strong>{selected.threatType}</strong>
            </div>
            <div className="detail-box">
              <span>Confidence Score</span>
              <strong>{selected.confidence}%</strong>
            </div>
            <div className="detail-box">
              <span>Risk Score</span>
              <strong>{selected.score}/100</strong>
            </div>
            <div className="detail-box">
              <span>Scanned At</span>
              <strong>{selected.scannedAt}</strong>
            </div>
          </div>

          <div className="analysis-block">
            <h3>Why it was flagged</h3>
            <ul>
              {selected.reasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
          </div>

          <div className="analysis-block dual">
            <div>
              <h3>Redirect Chain</h3>
              <ul>
                {selected.redirectChain.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
            <div>
              <h3>Security Insights</h3>
              <ul>
                {selected.insights.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          </div>
        </article>
      </section>

      <section className="bottom-grid">
        <article className="feature-card">
          <div className="section-title">
            <div>
              <p>Alert System</p>
              <h2>Protection Actions</h2>
            </div>
          </div>
          <div className="action-list">
            <div>
              <strong>Browser Warning Mode</strong>
              <p>Display a blocking banner before users open links classified as malicious.</p>
            </div>
            <div>
              <strong>Batch Investigation Queue</strong>
              <p>Send suspicious links to analysts or your backend pipeline for deeper sandbox analysis.</p>
            </div>
            <div>
              <strong>Threat Intel Connector</strong>
              <p>Prepared for VirusTotal, Google Safe Browsing, WHOIS, and custom blacklist integrations.</p>
            </div>
          </div>
        </article>

        <article className="feature-card">
          <div className="section-title">
            <div>
              <p>History Panel</p>
              <h2>Scan Timeline</h2>
            </div>
          </div>
          <div className="timeline">
            {results.slice(0, 5).map((item) => (
              <div key={item.id} className="timeline-item">
                <span className={badgeClass(item.risk)}>{item.risk}</span>
                <div>
                  <strong>{item.domain}</strong>
                  <p>{item.scannedAt}</p>
                </div>
              </div>
            ))}
          </div>
        </article>
      </section>
    </main>
  );
}
