// Test file for PII storage detection
function storeUserData(user) {
    // PII storage - email (should be detected)
    sessionStorage.setItem("userEmail", user.email);
    
    // PII storage - full name (should be detected)
    localStorage.setItem("fullName", user.firstName + " " + user.lastName);
    
    // PII storage - phone number (should be detected)
    localStorage.phoneNumber = user.phoneNumber;
    
    // PII storage - address (should be detected)
    sessionStorage.address = user.address;
}

function storeContactInfo(form) {
    // PII storage from form fields (should be detected)
    localStorage.setItem("userInfo", JSON.stringify({
        email: form.email,
        firstName: form.firstName,
        lastName: form.lastName,
        phoneNumber: form.phoneNumber
    }));
}

// Direct property access PII storage
function saveUserProfile(data) {
    // Should detect PII flows to storage
    sessionStorage.setItem("profile", data.email);
    localStorage.setItem("contact", data.phoneNumber);
}

// URL parameter PII storage
const params = new URLSearchParams(window.location.search);
const email = params.get('email');
if (email) {
    // Should detect email from URL stored to sessionStorage
    sessionStorage.setItem("userEmail", email);
}

// Safe pattern (should not be detected)
function storeNonPII() {
    localStorage.setItem("theme", "dark");  // Non-PII - should not detect
    sessionStorage.setItem("language", "en");  // Non-PII - should not detect
}

// Encrypted storage (should not be detected if encryption guard present)
function storeEncryptedPII(userData) {
    const encrypted = encrypt(userData.email);  // Has encryption guard
    localStorage.setItem("encryptedEmail", encrypted);  // Should not detect
}