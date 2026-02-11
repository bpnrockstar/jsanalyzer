// Test file for CSS injection detection
function createImageStyle(userInput) {
    // CSS injection via backgroundImage (should be detected)
    document.body.style.backgroundImage = "url(" + userInput + ")";
}

function setUserColor(color) {
    // CSS injection via color property (should be detected) 
    element.style.color = color;
}

function applyUserStyles(cssText) {
    // CSS injection via cssText (should be detected)
    element.style.cssText = cssText;
}

// URL parameter based CSS injection
const params = new URLSearchParams(window.location.search);
const background = params.get('bg');
if (background) {
    document.body.style.backgroundImage = `url(${background})`;  // Should detect
}

// CSS class injection
function setClassName(userClass) {
    element.className = userClass;  // Should be detected
}

// CSS rule injection
function insertCustomRule(rule) {
    document.styleSheets[0].insertRule(rule);  // Should be detected
}

// Safe pattern (should not be detected)
function setSafeColor() {
    element.style.color = "#ff0000";  // Literal value - should not detect
}