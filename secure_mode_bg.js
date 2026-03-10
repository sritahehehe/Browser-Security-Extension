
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
    chrome.proxy.settings.set({ value: PROXY_CONFIG, scope: 'regular' }, () => {
        console.log("[AntiPhish] Secure Mode ENABLED (SOCKS5 127.0.0.1:1080)");
    });
}

function disableSecureMode() {
    chrome.proxy.settings.clear({ scope: 'regular' }, () => {
        console.log("[AntiPhish] Secure Mode DISABLED");
    });
}

// Message Listener for Secure Mode
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (msg.type === "TOGGLE_SECURE_MODE") {
        const enable = msg.enable;
        if (enable) {
            enableSecureMode();
        } else {
            disableSecureMode();
        }
        sendResponse({ success: true });
    }
});

// Restore State on Startup
chrome.runtime.onStartup.addListener(() => {
    chrome.storage.local.get(['secureMode'], (res) => {
        if (res.secureMode) {
             console.log("[AntiPhish] Restoring Secure Mode state...");
             enableSecureMode();
        }
    });
});
