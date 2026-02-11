// Test file for Claude-style semantic analysis

// Test 1: Payment function without authorization
function processPayment(amount, userId) {
    // VULNERABLE: No auth check before processing payment!
    const totalAmount = parseFloat(amount);  // User input directly used
    
    stripe.charge({
        amount: totalAmount * 100,
        user: userId
    });
    
    return { success: true };
}

// Test 2: Admin function with privilege bypass
function promoteToAdmin(userId, isAdmin) {
    // VULNERABLE: isAdmin from user input
    if (isAdmin === "true") {
        updateUserRole(userId, "administrator");
        return { success: true };
    }
    return { success: false };
}

// Test 3: XSS vulnerability
function displayProfile(userInput) {
    // VULNERABLE: Direct innerHTML insertion
    document.getElementById("profile").innerHTML = userInput.bio;
    trackEvent("profile_viewed", userInput.userId);
}

// Test 4: Safe UI function
function updateTheme(colorName) {
    const validColors = ["blue", "red", "green"];
    
    if (validColors.includes(colorName)) {
        document.body.style.backgroundColor = colorName;
        return { success: true };
    }
    return { success: false };
}
