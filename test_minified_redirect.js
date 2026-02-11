// Test file for minified open redirect patterns
function handleNavigation(t) {
    // This should now be detected as open redirect
    window.location.href = t.url;
}

function navigateUser(data) {
    // Another pattern that should be detected
    window.location.href = data.redirect;
}

function teleCall(obj) {
    // Tel redirect (like in real app.js)
    window.location.href = "tel:".concat(obj.facetime);
}

// Safe pattern (should not be detected)
function safeRedirect() {
    window.location.href = "/safe-page";
}

// Array mapping pattern (like real minified code)
items.map(function(t, r) {
    if (t.url) {
        window.location.href = t.url;  // Should be detected
    }
});