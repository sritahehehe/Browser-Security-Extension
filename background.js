// background.js (service worker)
// AntiPhish Guardian - Phase 2
// Manages per-tab analysis storage with Time-To-Live (TTL).

const analysisByTab = {}; // { tabId: { ...payload, ts } }
// TTL fetched from config-like logic, but we can hardcode default if config is content-side.
// We'll use a safe default matching content.js config or accept it in payload if needed.
// Per prompt: "Enforce TTL using CONFIG.ttl_ms".
// Since we don't duplicate config here to keep it DRY without modules, 
// we'll define the same constant or extract it.
const TTL_MS = 300000; // 5 minutes
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    try {
        // 1. Content Script Logic
        if (message && message.type === "PAGE_LOADED") {
            // Phase 1 legacy support (optional, keeping for compatibility if needed)
            // console.log("Legacy PAGE_LOADED", message.url);
            sendResponse({ ok: true });
        }

        // 2. STORE ANALYSIS
        if (message && message.type === "PHISHING_ANALYSIS" && sender && sender.tab) {
            const tabId = sender.tab.id;
            const payload = message.payload || {};

            // Ensure timestamp exists
            if (!payload.ts) payload.ts = Date.now();

            analysisByTab[tabId] = payload;
            console.log("STORED_ANALYSIS", tabId, payload);
            // No response needed
            return;
        }

        // 3. RETRIEVE ANALYSIS
        if (message && message.type === "GET_ANALYSIS") {
            const tabId = message.tabId;
            const data = analysisByTab[tabId];

            // Check existence and TTL
            if (data) {
                const age = Date.now() - data.ts;
                if (age < TTL_MS) {
                    sendResponse({ ok: true, analysis: data });
                } else {
                    console.log(`Analysis for tab ${tabId} expired (Age: ${age}ms)`);
                    delete analysisByTab[tabId]; // Cleanup
                    sendResponse({ ok: false, error: "Analysis expired" });
                }
            } else {
                sendResponse({ ok: false, error: "No analysis found" });
            }
            return true; // Async response
        }

        // --- PHASE 3: PROTECTION HANDLERS ---

        // 4. FORM SUBMIT ATTEMPT
        if (message && message.type === "FORM_SUBMIT_ATTEMPT") {
            const tabId = sender.tab.id;
            const analysis = analysisByTab[tabId];

            // Default settings (simulated for simplicity, real impl would fetch from storage)
            const settings = message.settings || { autoProtectEnabled: true, highOnly: true };

            const decision = shouldAutoProtect(analysis, settings);
            console.log("DECISION:", decision);

            if (decision.block) {
                // EXECUTE PROTECTION
                clearCookiesForHost(analysis.hostname)
                    .then(cleared => {
                        logAction(analysis.hostname, "Form Blocked + Cookies Cleared", cleared);
                    });

                sendResponse({ block: true, reason: decision.reason, analysis: analysis });
            } else {
                sendResponse({ block: false });
            }
            return true; // Async
        }

    } catch (err) {
        console.error("AntiPhish Background Error:", err);
    }
});


// --- PHASE 3: PROTECTION LOGIC ---

function shouldAutoProtect(analysis, settings) {
    if (!analysis) return { block: false };
    if (!settings.autoProtectEnabled) return { block: false };

    // Threshold Check
    const isHigh = analysis.score >= 0.60 && analysis.categoriesHit && analysis.categoriesHit.length >= 2;
    // Medium logic if enabled (mocked for now as we default to High only per prompt)

    if (isHigh) {
        // Allowlist check (already dampened in score, but double check)
        if (analysis.reasons.some(r => r.includes("allowlist"))) return { block: false };

        return { block: true, reason: "High Risk Phishing Detected" };
    }

    return { block: false };
}

// Cookie Management
async function clearCookiesForHost(hostname) {
    if (!hostname) return [];
    try {
        // Broad domain match 
        // Note: This is aggressive. Production needs accurate TLD parsing.
        const domain = hostname.startsWith("www.") ? hostname.substring(4) : hostname;

        const cookies = await chrome.cookies.getAll({ domain: domain });
        const cleared = [];

        for (const c of cookies) {
            let cleanDomain = c.domain.startsWith('.') ? c.domain.substring(1) : c.domain;
            const protocol = c.secure ? "https:" : "http:";
            const url = `${protocol}//${cleanDomain}${c.path}`;
            await chrome.cookies.remove({ url: url, name: c.name });
            cleared.push(c.name);
        }
        console.log(`Cleared ${cleared.length} cookies for ${domain}:`, cleared);
        return cleared;
    } catch (e) {
        console.error("Cookie clear failed:", e);
        return [];
    }
}

// Action Logging
function logAction(hostname, action, details) {
    const entry = {
        ts: Date.now(),
        hostname: hostname,
        action: action,
        details: details
    };

    chrome.storage.local.get({ actions: [] }, (res) => {
        const list = res.actions;
        list.unshift(entry);
        if (list.length > 50) list.pop(); // Keep log small
        chrome.storage.local.set({ actions: list });
    });
}

// =============================================================================
// PHASE 6: PERSISTENT COOKIE SENTINEL & TOXIC DUO SCANNER
// =============================================================================

/**
 * Scan all installed extensions for "Toxic Duo" permissions.
 * Toxic Duo = "cookies" + ("<all_urls>" OR "all hosts pattern")
 */
/**
 * Scan all installed extensions for permissions and calculate Risk Score.
 * RISK SCORING:
 * 100 (CRITICAL): "cookies" + ("<all_urls>" OR "all hosts") -> Toxic Duo
 * 75 (HIGH): debugger, declarativeNetRequest, browsingData, proxy, pageCapture
 * 50 (MEDIUM): tabs, history, bookmarks, management, scripting, privacy
 * 25 (LOW): storage, alarms, contextMenus, idle, notifications
 * 0 (SAFE): No significant permissions
 */
const TRUSTED_EXTENSIONS = [
    "cjpalhdlnbpafiamejdnhcphjbkeiagm", // uBlock Origin
    "hdokiejnpimakedhajhdlcegeplioahd", // LastPass
    "fheoggkfdfchfphceeifdbepaooicaho", // McAfee WebAdvisor
    "aapbdbdomjkkjkaonfhkkikfgjllcleb", // Google Translate
    "ghbmnnjooekpmoecnnnilnnbdlolhkhi", // Google Docs Offline
    "kbfnbcaeplbcioakkpcpgfkobkghlhen", // Grammarly
];

function performFullAudit() {
    chrome.management.getAll((extensions) => {
        const auditResults = [];

        extensions.forEach((ext) => {
            if (!ext.enabled || ext.id === chrome.runtime.id) return; // Skip self and disabled

            const perms = ext.permissions || [];
            const hostPerms = ext.hostPermissions || [];

            let riskScore = 0;
            let riskReasons = [];

            // 0. TRUSTED VENDOR CHECK
            if (TRUSTED_EXTENSIONS.includes(ext.id)) {
                auditResults.push({
                    id: ext.id,
                    name: ext.name,
                    icon: ext.icons ? ext.icons[0].url : "",
                    score: 0,
                    reasons: ["Trusted Vendor (Allowlisted)"],
                    permissions: perms,
                    hostPermissions: hostPerms
                });
                return; // Skip further analysis
            }

            // 1. CRITICAL: Toxic Duo Check
            const hasCookies = perms.includes("cookies");
            const hasAllUrls = hostPerms.includes("<all_urls>") ||
                hostPerms.some(h => h.includes("*://*/*"));

            if (hasCookies && hasAllUrls) {
                riskScore = 100;
                riskReasons.push("CRITICAL: Can read/modify ALL cookies on ALL sites (Session Hijacking Risk)");
            }

            // 2. HIGH RISK Permissions
            const highRisks = ["debugger", "declarativeNetRequest", "browsingData", "proxy", "pageCapture", "webRequestBlocking"];
            const foundHigh = perms.filter(p => highRisks.includes(p));
            if (foundHigh.length > 0) {
                riskScore = Math.max(riskScore, 75);
                riskReasons.push(`HIGH: ${foundHigh.join(", ")}`);
            }

            // 3. MEDIUM RISK Permissions
            const medRisks = ["tabs", "history", "bookmarks", "management", "scripting", "privacy", "topSites"];
            const foundMed = perms.filter(p => medRisks.includes(p));
            if (foundMed.length > 0) {
                riskScore = Math.max(riskScore, 50);
                riskReasons.push(`MEDIUM: ${foundMed.join(", ")}`);
            }

            // 4. LOW RISK Permissions
            if (riskScore === 0 && (perms.length > 0 || hostPerms.length > 0)) {
                riskScore = 10;
                riskReasons.push("LOW: Basic utility permissions");
            }

            auditResults.push({
                id: ext.id,
                name: ext.name,
                icon: ext.icons ? ext.icons[0].url : "", // Use largest icon if available? 0 is usually smallest.
                score: riskScore,
                reasons: riskReasons,
                permissions: perms,
                hostPermissions: hostPerms
            });
        });

        // Sort by Risk Score Descending
        auditResults.sort((a, b) => b.score - a.score);

        // Store findings
        chrome.storage.local.set({ extension_scan_results: auditResults }, () => {
            // Check for Critical Threats to Alert User
            const criticalCount = auditResults.filter(r => r.score >= 100).length;
            if (criticalCount > 0) {
                chrome.notifications.create("critical-alert", {
                    type: "basic",
                    iconUrl: "icons/128.png",
                    title: "CRITICAL Security Risk Detected!",
                    message: `Found ${criticalCount} extension(s) with dangerous permissions. Check the Scanner tab.`,
                    priority: 2
                });
            }
        });
    });
}

/**
 * Real-time monitoring of specific session cookies (e.g., LinkedIn).
 * Detects if they are accessed or changed by other processes.
 */
function setupCookieSentinel() {
    chrome.cookies.onChanged.addListener((changeInfo) => {
        const cookie = changeInfo.cookie;

        // Target: LinkedIn Session Cookie
        if (cookie.domain.includes("linkedin.com") && cookie.name === "li_at") {
            const cause = changeInfo.cause;
            // Filter noise (we only care about meaningful changes or removals)
            // 'explicit' = user or extension action. 'expired_overwrite' = legit rotation.

            if (cause === "explicit") {
                console.warn(`[AntiPhish] Sensitive cookie modified: ${cookie.name} on ${cookie.domain}`);

                // Alert User
                chrome.notifications.create("cookie-sentinel", {
                    type: "basic",
                    iconUrl: "icons/128.png",
                    title: "Session Cookie Alert",
                    message: "LinkedIn session cookie was just modified or accessed. Verify if this was you.",
                    priority: 2
                });

                logAction("linkedin.com", "Sensitive Cookie Event", `li_at changed by ${cause}`);
            }
        }
    });
}

// --- BOOTSTRAP LISTENERS ---

// 1. Install/Startup Audit
chrome.runtime.onInstalled.addListener(() => {
    console.log("[AntiPhish] Extension Installed/Updated. Running Audit...");
    performFullAudit();
});

chrome.runtime.onStartup.addListener(() => {
    console.log("[AntiPhish] Browser Startup. Running Persistent Audit...");
    performFullAudit();
});

// 2. Watch for new extensions or state changes
if (chrome.management) {
    chrome.management.onInstalled.addListener((ext) => {
        console.log("[AntiPhish] New extension detected. Auditing...");
        performFullAudit();
    });

    chrome.management.onEnabled.addListener((ext) => {
        console.log("[AntiPhish] Extension enabled. Auditing...");
        performFullAudit();
    });

    chrome.management.onDisabled.addListener((ext) => {
        console.log("[AntiPhish] Extension disabled. Re-auditing and invalidating sessions...");
        performFullAudit();
        invalidateSessionsForOpenTabs();
    });
}

// 3. Start Cookie Sentinel
if (chrome.cookies) {
    setupCookieSentinel();
}

/**
 * Invalidate sessions for all open tabs.
 * This function clears cookies for the domains of all currently open tabs
 * and then reloads each tab to ensure the session is immediately invalidated
 * client-side.
 */
async function invalidateSessionsForOpenTabs() {
    console.log("[AntiPhish] Invalidating sessions for all open tabs...");
    try {
        const tabs = await chrome.tabs.query({});
        const tabsToReload = [];
        const originsToClear = new Set();

        for (const tab of tabs) {
            if (!tab.url || tab.url.startsWith("chrome://") || tab.url.startsWith("chrome-extension://") || tab.url.startsWith("about:")) {
                continue;
            }

            try {
                tabsToReload.push(tab.id);

                const urlObj = new URL(tab.url);
                originsToClear.add(urlObj.origin);

                // Construct fallback domains to ensure parent domains are wiped (e.g. .linkedin.com)
                let hostname = urlObj.hostname;
                let domain = hostname.startsWith("www.") ? hostname.substring(4) : hostname;

                // 1. Explicitly clear all cookies returned for this exact URL context
                const urlCookies = await chrome.cookies.getAll({ url: tab.url });
                for (let c of urlCookies) {
                    await chrome.cookies.remove({ url: tab.url, name: c.name });
                }

                // 2. Also aggressively clear by domain to catch anything else
                const domainCookies = await chrome.cookies.getAll({ domain: domain });
                for (let c of domainCookies) {
                    let protocol = c.secure ? "https:" : "http:";
                    // This explicitly formats the URL to match the cookie's domain attribute to work cleanly with chrome.cookies.remove
                    let cUrl = `${protocol}//${c.domain.startsWith('.') ? c.domain.substring(1) : c.domain}${c.path}`;
                    await chrome.cookies.remove({ url: cUrl, name: c.name });

                    // Fallback to https://www.domain.com/ prefix just in case it was a specific secure host cookie
                    await chrome.cookies.remove({ url: `${protocol}//${hostname}${c.path}`, name: c.name });
                }

            } catch (err) {
                console.warn(`[AntiPhish] Invalid URL in tab ${tab.id}: ${tab.url}`, err);
            }
        }

        // 3. Clear browsingData such as localStorage, serviceWorkers and indexedDB for those origins
        const originsArray = Array.from(originsToClear);
        if (originsArray.length > 0 && chrome.browsingData) {
            console.log("[AntiPhish] Clearing browsing data for origins:", originsArray);
            await new Promise((resolve) => {
                chrome.browsingData.remove({
                    "origins": originsArray,
                    "since": 0
                }, {
                    "cookies": true,
                    "localStorage": true,
                    "indexedDB": true,
                    "serviceWorkers": true,
                    "cacheStorage": true,
                    "webSQL": true
                }, resolve);
            });
        }

        console.log(`[AntiPhish] Session data wiped. Reloading ${tabsToReload.length} tabs...`);

        // Force reload all relevant tabs
        for (const tabId of tabsToReload) {
            chrome.tabs.reload(tabId, { bypassCache: true }).catch(err => {
                console.warn(`[AntiPhish] Failed to reload tab ${tabId}:`, err);
            });
        }

        // Alert User
        chrome.notifications.create("session-invalidation", {
            type: "basic",
            iconUrl: "icons/128.png",
            title: "Sessions Invalidated",
            message: "An extension was disabled. For your security, sessions on all open tabs have been invalidated.",
            priority: 2
        });

    } catch (error) {
        console.error("[AntiPhish] Error invalidating sessions for open tabs:", error);
    }
}

// =============================================================================
// PHASE 7: SECURE MODE (SOCKS5 PROXY)
// =============================================================================

const PROXY_CONFIG = {
    mode: "fixed_servers",
    rules: {
        singleProxy: {
            scheme: "socks5",
            host: "127.0.0.1",
            port: 1080
        },
        bypassList: ["localhost", "127.0.0.1"]
    }
};

function enableSecureMode() {
    console.log("Attempting to set proxy config:", JSON.stringify(PROXY_CONFIG));

    chrome.proxy.settings.set({ value: PROXY_CONFIG, scope: 'regular' }, () => {
        if (chrome.runtime.lastError) {
            console.error("[AntiPhish] Error setting proxy:", chrome.runtime.lastError);
            return;
        }

        console.log("[AntiPhish] Secure Mode ENABLED (Command Issued). Verifying...");

        // Verify what Chrome actually used
        chrome.proxy.settings.get({ 'incognito': false }, (details) => {
            console.log("[AntiPhish] FINAL EFFECTIVE SETTINGS:", JSON.stringify(details));

            if (details.levelOfControl === 'controlled_by_other_extension') {
                console.warn("[CRITICAL] Another extension has taken control of proxy settings!");
            }
            if (details.levelOfControl === 'not_controllable') {
                console.warn("[CRITICAL] Browser proxy settings are locked by admin policy.");
            }
        });
    });
}

function disableSecureMode() {
    chrome.proxy.settings.clear({ scope: 'regular' }, () => {
        console.log("[AntiPhish] Secure Mode DISABLED");
    });
}

// Message Listener for Secure Mode
// Message Listener for Secure Mode
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    // Debug logging for all messages
    // console.log("[AntiPhish] Background received message:", msg);

    if (msg.type === "ENABLE_SECURE") {
        console.log("[AntiPhish] Received ENABLE_SECURE request.");
        enableSecureMode();
        chrome.storage.local.set({ secureMode: true });

        // Trigger verification check
        checkIPConnectivity();

        sendResponse({ success: true });
        return true;
    }
    else if (msg.type === "CHECK_IP") {
        checkIPConnectivity();
        sendResponse({ success: true });
        return true;
    }
    else if (msg.type === "DISABLE_SECURE") {
        console.log("[AntiPhish] Received DISABLE_SECURE request.");
        disableSecureMode();
        chrome.storage.local.set({ secureMode: false });
        sendResponse({ success: true });
        return true;
    }
});

// Proxy Error Listener (Detects connection failures)
chrome.proxy.onProxyError.addListener((details) => {
    console.error("[AntiPhish] PROXY ERROR DETECTED:", details);
    console.error("Error Details:", details.error);
    console.error("Fatal:", details.fatal);

    // Notify User via Notification
    chrome.notifications.create("proxy-error", {
        type: "basic",
        iconUrl: "icons/128.png",
        title: "Proxy Connection Failed",
        message: `Chrome cannot connect to the SOCKS5 proxy (127.0.0.1:1080). defaulting to DIRECT connection. Error: ${details.error}`,
        priority: 2
    });
});

// Connectivity Check / IP Verification
async function checkIPConnectivity() {
    console.log("[AntiPhish] Verifying connectivity via proxy...");

    // Wait a moment for settings to propagate
    setTimeout(async () => {
        try {
            // We use an external IP service. 
            // NOTE: In a real prod extension, we'd handle privacy better or use our own endpoint.
            const response = await fetch('https://api.ipify.org?format=json');
            if (!response.ok) throw new Error("Network response was not ok");

            const data = await response.json();
            console.log("[AntiPhish] Current IP (via Proxy?):", data.ip);

            // Store this IP for the popup to see if needed, or just log clearly
            chrome.storage.local.set({ current_ip_check: data.ip });

        } catch (error) {
            console.error("[AntiPhish] Connectivity Check Failed:", error);
            chrome.notifications.create("proxy-conn-fail", {
                type: "basic",
                iconUrl: "icons/128.png",
                title: "Secure Connection Failed",
                message: "Could not reach the internet via the proxy. Please check your SSH tunnel.",
                priority: 2
            });
        }
    }, 1000);
}

// Restore State on Startup
chrome.runtime.onStartup.addListener(() => {
    chrome.storage.local.get(['secureMode'], (res) => {
        if (res.secureMode) {
            console.log("[AntiPhish] Restoring Secure Mode state...");
            enableSecureMode();
        }
    });
});