// test_real_patterns.js - Extracted from app.js for focused testing

// 1. CRITICAL: Open Redirect (from app.js lines 4684-4697)
function handleNavigation(menuItem) {
    if (menuItem.url) {
        // VULN: Direct assignment without validation
        window.location.href = menuItem.url;  // Line 4684 pattern
    }
    if (menuItem.facetime) {
        // VULN: tel: scheme but could be manipulated
        window.location.href = "tel:".concat(menuItem.facetime);  // Line 4697 pattern
    }
}

// 2. CRITICAL: Open Redirect with hardcoded (from app.js lines 9168-9170)  
function redirectToSOS(error) {
    if (error) {
        window.location.assign("http://localhost:3000/HTO/sos?&error=true");
    } else {
        window.location.assign("http://localhost:3000/HTO/sos");
    }
}

// 3. MEDIUM: CSS Injection (from app.js lines 180-185)
function createImageStyle(imageConfig) {
    return {
        frontImgCss: imageConfig.imgUrl ? {
            backgroundImage: "url(".concat(imageConfig.imgUrl, ")"),  // VULN: No validation
            backgroundRepeat: "no-repeat",
            backgroundSize: "contain"
        } : {}
    };
}

// 4. MEDIUM: Session Storage Data Exposure (from app.js lines 1964-1977)
function storeUserData(userData) {
    // VULN: Storing PII in client storage
    window.sessionStorage.setItem("userEmail", userData.email || "");
    window.sessionStorage.setItem("userPh", userData.telephone || "");
    localStorage.setItem("dittoCompare", window.location.href);
}

// 5. HIGH: API Keys and Endpoints Exposed (from app.js lines 1003-1260)
const API_CONFIG = {
    baseUrl: "https://api-gateway.juno.lenskart.com",
    dittoAuth: "/v2/utility/ditto/customer/authentication/token/", 
    frameSize: "https://lenskart-prod.firebaseapp.com/api/v1/frame-size/calculate",
    yotpoConfig: { 
        apiKey: "yRLOxOqElIsw88TIlZ1GZE9GxjFBP5oNzH49HEnC"  // VULN: Exposed API key
    }
};

// 6. MEDIUM: URL Parameter Usage (from app.js lines 7881, 7914) 
function processUrlParams() {
    var searchParams = window.location.search;  // VULN: Direct use without validation
    var pathname = window.location.pathname;
    
    // Potential injection if used unsafely
    return {
        search: searchParams,
        path: pathname
    };
}

// 7. LOW: JSON Parsing Without Validation (from app.js line 2266)
function parseRedisConfig(redisData) {
    // VULN: No try-catch, could crash app
    var config = redisData.RBI_POLICY_MARKETPLACE_CONFIG ? 
        JSON.parse(redisData.RBI_POLICY_MARKETPLACE_CONFIG) : {};
    return config;
}

// 8. Additional patterns from webpack bundle
function dynamicImport(moduleName) {
    // Common webpack pattern - could be vulnerable if moduleName is user-controlled
    return Promise.all([r.e(0), r.e(4), r.e(18)]).then(r.t.bind(null, moduleName, 7));
}

// 9. PostMessage patterns (common in SPAs)
window.addEventListener('message', function(event) {
    // Check if this exists in app.js bundle
    if (event.origin === 'https://trusted.lenskart.com') {
        document.body.innerHTML = event.data.content;  // Potential XSS
    }
}, false);

// 10. DOM manipulation from user data
function updateUserProfile(profileData) {
    document.getElementById('userName').innerHTML = profileData.name;  // VULN: XSS
    document.getElementById('userBio').textContent = profileData.bio;  // Safe
}