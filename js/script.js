// Create a JSON string that defines the password rules
const rulesJSON = `[
    {
        "label": "At least 8 characters",
        "type": "length",
        "min": 8
    },

    {
        "label": "12 or more characters",
        "type": "length",
        "min": 12
    },

    {
        "label": "An uppercase letter (A-Z)",
        "type": "pattern",
        "value": "[A-Z]"
    },

    {
        "label": "A lowercase letter (a-z)",
        "type": "pattern",
        "value": "[a-z]"
    },

    {
        "label": "A number (0-9)",
        "type": "pattern",
        "value": "[0-9]"
    }, 

    {
        "label": "A special character (!@#$%^&*)",
        "type": "pattern",
        "value": "[^A-Za-z0-9]"
    }
]`;

// Convert the JSON string into a JavaScript array
const rules = JSON.parse(rulesJSON);

// Get references to the DOM elements
const passwordInput = document.getElementById("passwordInput");
const showPasswordCheckbox = document.getElementById("showPassword");
const progressBar = document.getElementById("progressBar");
const checklist = document.getElementById("checklist");
const resultContainer = document.getElementById("result");
const breachContainer = document.getElementById("breach");
const checkButton = document.getElementById("button");

// Check password using Have I Been Pwned API
async function checkPwnedPassword(password) {

    // Convert password into SHA-1 hash
    const data = new TextEncoder().encode(password);
    const hashBuffer = await crypto.subtle.digest("SHA-1", data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    const hash = hashArray.map(b =>
        b.toString(16).padStart(2, "0")
    ).join("").toUpperCase();

    // Split hash into prefix and suffix
    const prefix = hash.substring(0, 5);
    const suffix = hash.substring(5);

    // Send request to API
    const URL = `https://api.pwnedpasswords.com/range/${prefix}`;
    const response = await fetch(URL);
    if (!response.ok) {
        throw new Error("API request failed");
    }
    const result = await response.text();

    // Check if password exists in the results
    const hashes = result.split("\n");
    for (let i = 0; i < hashes.length; i++) {
        const parts = hashes[i].trim().split(":");

        if (parts[0] === suffix) {
            return Number(parts[1]);
        }
    }
    return 0;
}

// Set the progress bar to 0% when the page loads
progressBar.style.width = "0%";

// Function to check the password against the rules
async function checkPassword() {
    const password = passwordInput.value;
    let score = 0; 

    // Clear the previous checklist
    checklist.innerHTML = "";

    // Hide the progress bar and checklist
    progressBar.parentElement.style.display = "block";
    checklist.style.display = "block";

    // Loop through the rules and check if the password meets each one
    for (let i = 0; i < rules.length; i++) {
        const rule = rules[i];
        let isValid = false;

        // Check the password length or pattern
        if (rule.type === "length") {
            isValid = password.length >= rule.min;
        } else if (rule.type === "pattern") {
            isValid = new RegExp(rule.value).test(password);
        }

        // Increase the score if the rule is met
        if (isValid) {
            score++;
        }

        // Create a list item for the checklist
        const listItem = document.createElement("li");
        if (isValid) {
            listItem.textContent = "✓ " + rule.label;
            listItem.classList.add("met");
        } else {
            listItem.textContent = "✗ " + rule.label;
        }

        checklist.appendChild(listItem);
    }

    // Update the progress bar based on the number of rules met
    progressBar.style.width = (score / rules.length * 100) + "%";

    // Display the password strength result
    if (password.length < 8 || score <= 2) {
        resultContainer.className = "result weak";
        resultContainer.innerHTML = `
            <h1>Weak</h1>
            <p>Too weak! Consider adding more characters, uppercase letters, numbers, and special characters to make it stronger.</p>
        `;
    } else if (score < rules.length) {
        resultContainer.className = "result moderate";
        resultContainer.innerHTML = `
            <h1>Moderate</h1>
            <p>Not bad! Consider adding more characters, uppercase letters, numbers, and special characters to make it stronger.</p>
        `;
    } else {
        resultContainer.className = "result strong";
        resultContainer.innerHTML = `
            <h1>Strong</h1>
            <p>Your password is strong!</p>
        `;
    }

    // Check password for data breaches
    try {
        const count = await checkPwnedPassword(password);

        if (count > 0) {
            breachContainer.innerHTML = `
                <p class="breach-warning">
                    ⚠️ Warning! This password has appeared
                    ${count.toLocaleString()} times in data breaches.
                </p>
            `;
        } else {
            breachContainer.innerHTML = `
                <p class="breach-safe">
                    ✓ This password was not found in known data breaches.
                </p>
            `;
        }

    } catch (error) {
        breachContainer.innerHTML = `
            <p>Unable to check for data breaches. Please try again.</p>
        `;
    }
}

// Show or hide the password when the checkbox changes
showPasswordCheckbox.addEventListener("change", function() {
    if (this.checked) {
        passwordInput.type = "text";
    } else {
        passwordInput.type = "password";
    }
});

// Check the password when the user clicks the button
checkButton.addEventListener("click", checkPassword);
