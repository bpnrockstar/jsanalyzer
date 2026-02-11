// Integration Test: Verify all 4 critical flaw fixes work in real scanning
// This file contains vulnerabilities that should be caught by the new analysis engines

// ══════════════════════════════════════════════════════════════════════════════
// FLAW #1 FIX TEST: Constraint Tracking (Deep Symbolic Execution)
// ══════════════════════════════════════════════════════════════════════════════

function complexRoleCheck(user) {
    // Complex condition that shallow analysis would miss
    const role = user.getRole(); // Assume user-controlled
    const isAdmin = role === "admin" || role.includes("admin");
    
    if (isAdmin) {
        // Without constraint tracking, this might be missed
        executeAdminCommand(user.input);  // Potential XSS if user.input is tainted
    }
}

function nestedAuthBypass() {
    const token = localStorage.getItem('authToken');  // User-controlled storage
    const decoded = parseJWT(token);
    
    // Multi-level constraint
    if (decoded.role === "admin" || decoded.permissions.includes("ADMIN")) {
        // Constraint tracking should flag this as auth bypass risk
        grantFullAccess(decoded.userId);
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// FLAW #2 FIX TEST: Rich Abstract Value Labels (Taint Survival)
// ══════════════════════════════════════════════════════════════════════════════

function weirdJavaScriptTransform() {
    const userInput = new URLSearchParams(location.search).get('data');  // URL origin
    
    // Closure transformation (pattern-biased analysis would lose taint)
    const wrapped = (() => userInput)();
    const doubleWrapped = (function() { return wrapped; })();
    
    // Should STILL detect taint here (rich labels preserve through transformations)
    document.innerHTML = doubleWrapped;  // XSS!
}

function storageToDOM() {
    // STORAGE origin
    const cachedData = sessionStorage.getItem('userData');
    
    // Complex transformation chain
    const decoded = JSON.parse(cachedData);
    const rendered = ((data) => `<div>${data}</div>`)(decoded.name);
    
    // Rich labels should track: STORAGE → JSON → closure → sink
    document.body.innerHTML = rendered;  // XSS with STORAGE origin
}

// ══════════════════════════════════════════════════════════════════════════════
// FLAW #3 FIX TEST: Workflow Analysis (Business Logic)
// ══════════════════════════════════════════════════════════════════════════════

async function directPaymentBypass() {
    // BUSINESS LOGIC VULNERABILITY: Skip checkout and go straight to payment
    const cart = getShoppingCart();
    
    // BAD: Should call checkout() first to validate prices
    await processPayment(cart.items, cart.total);  // Workflow violation!
}

function authenticationSkip(username) {
    // BUSINESS LOGIC: Skip MFA verification
    const user = findUser(username);
    
    // BAD: Should call verifyMFA() after login()
    login(user);
    grantAccess(user);  // Workflow violation - no MFA!
}

function raceConditionRisk() {
    // RACE CONDITION: Concurrent modifications
    let cartTotal = getCartTotal();
    
    updateCartItem(newItem);  // Race: another thread could modify cart
    processPayment(cartTotal);  // Uses stale total!
}

async function idorWithoutOwnership(userId, documentId) {
    // IDOR: No ownership verification
    const document = await fetchDocument(documentId);
    
    // BAD: Should call verifyOwnership(userId, documentId)
    updateDocument(documentId, newContent);  // IDOR vulnerability!
}

// ══════════════════════════════════════════════════════════════════════════════
// FLAW #4 FIX TEST: Performance Optimization (Not runtime testable)
// ══════════════════════════════════════════════════════════════════════════════
// This fix is about caching and incremental analysis - measured via benchmarks

// Large React-like component to test performance
function MassiveComponent() {
    // Simulate large SPA with many renders
    const [state, setState] = useState(initialState);
    
    useEffect(() => {
        const data = fetch('/api/user');  // Should be cached on re-scan
        renderUserData(data);
    }, []);
    
    // Performance optimizer should cache analysis of this component
    return React.createElement('div', null, 
        state.items.map(item => 
            React.createElement(ChildComponent, { key: item.id, data: item })
        )
    );
}

// ══════════════════════════════════════════════════════════════════════════════
// Expected Results:
// ══════════════════════════════════════════════════════════════════════════════
// 
// Flaw #1 Fix (Constraint Tracking):
//   - Should detect XSS in complexRoleCheck() via constraint propagation
//   - Should detect auth bypass in nestedAuthBypass() with multi-level constraints
//
// Flaw #2 Fix (Rich Abstract Values):
//   - Should detect XSS in weirdJavaScriptTransform() through closure chain
//   - Should detect XSS in storageToDOM() with STORAGE origin label
//
// Flaw #3 Fix (Workflow Analysis):
//   - Should detect payment bypass in directPaymentBypass()
//   - Should detect auth skip in authenticationSkip()
//   - Should detect race condition in raceConditionRisk()
//   - Should detect IDOR in idorWithoutOwnership()
//
// Flaw #4 Fix (Performance):
//   - Re-scanning this file should be 5-9x faster with caching
//   - MassiveComponent should use cached analysis
