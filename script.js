// 1. SELECT THE NODES (The Sniper Rifles)
const loginForm = document.getElementById('login-form');
const usernameInput = document.getElementById('username');
const passwordInput = document.getElementById('password');
const messageBox = document.getElementById('login-message');

// 2. ATTACH THE EVENT LISTENER (The Trigger)
loginForm.addEventListener('submit', function(event) {
    
    // CRITICAL: This stops the browser's default action of refreshing the page
    event.preventDefault(); 
    
    // 3. CAPTURE THE DATA
    const enteredUsername = usernameInput.value;
    const enteredPassword = passwordInput.value;

    // 4. THE LOGIC (A terrible, hardcoded password - a common vulnerability)
    if (enteredUsername === "admin" && enteredPassword === "hacktheplanet") {
        messageBox.textContent = "ACCESS GRANTED. Welcome, Admin.";
        messageBox.style.color = "#3fb950"; // Green
    } else {
        messageBox.textContent = "ACCESS DENIED. Intrusion logged.";
        messageBox.style.color = "#ff7b72"; // Red
    }
    
    // Log it to the console (F12) so we can see what the code is doing behind the scenes
    console.log("Attempted Username: " + enteredUsername);
    console.log("Attempted Password: " + enteredPassword);
});