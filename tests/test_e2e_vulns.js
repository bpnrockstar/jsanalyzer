// test_vulnerabilities_e2e.js - End-to-end test file with known vulnerability patterns
// Each section tests a specific detector improvement

// ===== 1. SCOPE-CROSSING (Phase 2: ScopeStack) =====
// The variable 'userInput' should only be tainted inside funcA's scope
function funcA() {
    var userInput = location.hash.slice(1);
    eval(userInput);  // REAL: eval of user input in same scope
}

function funcB() {
    var userInput = "safe-constant";
    eval(userInput);  // FALSE POSITIVE: 'userInput' here is a safe constant, different scope
}

// ===== 2. PATH SENSITIVITY (Phase 4: Branch Awareness) =====
function handleData(data) {
    if (data.validated) {
        var clean = DOMPurify.sanitize(data.html);
        document.innerHTML = clean;  // SAFE: sanitized branch
    } else {
        var raw = data.html;
        document.innerHTML = raw;  // VULN: unsanitized branch
    }
}

// ===== 3. TAINT-WIRED EVAL (Phase 3) =====
function safeEval() {
    var config = JSON.parse('{"key": "value"}');
    eval(config.key);  // LOW RISK: hardcoded JSON, no user input flow
}

function dangerousEval() {
    var param = new URLSearchParams(window.location.search).get('cmd');
    eval(param);  // HIGH: direct user input from URL parameter
}

// ===== 4. SSRF DETECTION (Phase 3: Taint-Wired) =====
function fetchUserUrl() {
    var url = document.getElementById('url-input').value;
    fetch(url);  // VULN: user-controlled URL
}

function fetchHardcodedUrl() {
    var apiUrl = "https://api.example.com/data";
    fetch(apiUrl);  // SAFE: hardcoded URL
}

// ===== 5. POSTMESSAGE (Phase 3: Improved Handler Analysis) =====
window.addEventListener('message', function(event) {
    // No origin check at all!
    eval(event.data.code);  // VULN: no origin check + eval of message data
});

window.addEventListener('message', function(event) {
    if (event.origin !== 'https://trusted.example.com') return;
    document.getElementById('output').textContent = event.data.text;  // SAFE: origin checked + textContent
});

// ===== 6. NOSQL INJECTION (Phase 7: AST Walk) =====
function unsafeMongoQuery(req) {
    var userFilter = JSON.parse(req.body.filter);
    db.collection('users').find(userFilter);  // VULN: user-controlled query object
}

function unsafeMongoWhere(req) {
    var code = req.query.code;
    db.collection('data').find({ $where: code });  // VULN: $where with user input
}

// ===== 7. PROTOTYPE POLLUTION =====
function mergeObjects(target, source) {
    for (var key in source) {
        target[key] = source[key];  // VULN if source is user-controlled
    }
}

// ===== 8. OPEN REDIRECT =====
function redirect() {
    var next = new URLSearchParams(location.search).get('next');
    window.location.href = next;  // VULN: open redirect from URL param
}

// ===== 9. DOM XSS =====
function renderComment() {
    var comment = location.hash.slice(1);
    document.getElementById('comments').innerHTML = comment;  // VULN: DOM XSS
}

// ===== 10. CSRF TOKEN MISSING =====
function deleteAccount() {
    fetch('/api/account', {
        method: 'DELETE',
        credentials: 'include'
        // No CSRF token
    });
}

// ===== 11. CLICKJACKING =====
// No X-Frame-Options or CSP frame-ancestors (would be detected in headers)

// ===== 12. SENSITIVE DATA EXPOSURE =====
var API_KEY = "sk-proj-abc123def456";
var password = "admin123";
localStorage.setItem('auth_token', API_KEY);
