// Test file for false positive reduction
function testLiteralValues() {
    // These should NOT be detected as open redirects (false positive reduction)
    window.location.href = "/safe-page";           // Literal path - should not detect
    window.location.href = "https://example.com";  // Literal URL - should not detect
    window.location.href = "#section1";           // Literal fragment - should not detect
    
    // These should NOT be detected (literal strings)
    const message = "hello";                       // Simple literal - should not detect
    const number = 42;                             // Numeric literal - should not detect
    const flag = true;                             // Boolean literal - should not detect
    const empty = null;                            // Null literal - should not detect
}

function testDynamicValues(userInput) {
    // These SHOULD still be detected (dynamic values)
    window.location.href = userInput;             // Dynamic input - should detect
    window.location.href = "/page?id=" + userParam; // Dynamic construction - should detect
    window.location.href = `${baseUrl}/redirect`; // Template literal with var - should detect
}

function testObjectProperties(obj) {
    // These SHOULD be detected (our minified patterns)
    window.location.href = obj.url;               // Object property - should detect
    window.location.href = obj.redirect;          // Object property - should detect  
    window.location.href = obj.link;              // Object property - should detect
}

function testEdgeCases() {
    // Potential injection patterns should still be detected
    window.location.href = "javascript:alert(1)"; // JavaScript URI - should detect
    element.innerHTML = "${userInput}";            // Template injection - should detect
    element.style.backgroundImage = "url(data:...)"; // Data URI - should detect
}

// Array handling with mixed values
function testArrayPatterns(items) {
    items.map(function(item, index) {
        if (item.url) {
            // Should detect object property access
            window.location.href = item.url;
        }
        
        if (item.safe === true) {
            // Should NOT detect literal assignment
            window.location.href = "/safe-default";
        }
    });
}

// Safe assignments that should not trigger
function testSafePatterns() {
    const config = {
        theme: "dark",           // Literal values in object
        version: 1.0,            // Numeric literal  
        enabled: false           // Boolean literal
    };
    
    // Literal path redirects (common pattern)
    window.location.href = "/login";
    window.location.href = "/dashboard";
    window.location.href = "/logout";
}