/*
 * SafeHire – chatbot.js
 *
 * A simple rule-based chatbot.
 * It matches user input against keyword patterns and returns
 * a relevant answer from a predefined response map.
 *
 * This is 100% client-side — no API call needed.
 * Easy to explain in Viva: "If user says X, bot says Y."
 */

// ── Response Map ──
// Each entry: array of trigger keywords → response text
const BOT_RULES = [
    {
        triggers: ["red flag", "sign", "warning", "fake", "identify", "spot"],
        response: "🚩 Common red flags in fake internship postings:\n• Unrealistic salary for the role\n• No company name or 'Confidential MNC'\n• WhatsApp or Telegram contact only\n• Registration fee or security deposit\n• 'No interview' or 'Direct joining'\n• Very short job description\n• ALL CAPS and pressure words like URGENT"
    },
    {
        triggers: ["verify", "check", "real", "legitimate", "confirm", "trust"],
        response: "✅ To verify a company:\n1. Search the company name on MCA India portal (mcaportal.gov.in)\n2. Check their official website (not just Google)\n3. Look for reviews on Glassdoor or Ambitionbox\n4. Call their official phone number\n5. Apply through their official career page, not WhatsApp"
    },
    {
        triggers: ["fee", "pay", "deposit", "security", "registration fee", "money"],
        response: "💰 NEVER pay any fee to get a job! Legitimate companies pay YOU — you never pay them. Registration fees, security deposits, and 'processing charges' are 100% scam tactics. Report such postings immediately."
    },
    {
        triggers: ["how", "work", "detect", "safehire", "algorithm", "model"],
        response: "⚙️ SafeHire uses a Keyword-Weighted Scoring Engine based on EMSCAD (17,880 job postings dataset). It checks 25+ red flags like salary claims, company legitimacy, contact methods, and language patterns. Each flag adds to a risk score. Above a threshold → FRAUD!"
    },
    {
        triggers: ["scam", "fraud", "cheated", "lost money", "tricked", "victim"],
        response: "🆘 If you were scammed:\n1. File FIR at your local police station\n2. Report online at cybercrime.gov.in\n3. Call National Consumer Helpline: 1800-11-4000\n4. Block the scammer on all platforms\n5. Save all screenshots as evidence\n6. Inform your bank immediately if you paid"
    },
    {
        triggers: ["platform", "website", "safe site", "trusted", "internshala", "linkedin"],
        response: "🛡️ Trusted job/internship platforms:\n• Internshala.com\n• LinkedIn.com\n• Naukri.com\n• Indeed.com\n• Unstop (unstop.com)\n• Official company career pages\n\nAvoid postings that come only through WhatsApp forwards!"
    },
    {
        triggers: ["emscad", "dataset", "data", "research"],
        response: "📊 EMSCAD (Employment Scam Aegean Dataset) contains 17,880 real and fake job postings. Researchers found that fraudulent postings often lack company logos, have unrealistic salaries, and use vague location data. SafeHire uses these patterns to train its scoring engine."
    },
    {
        triggers: ["badge", "game", "scam quest", "play", "score"],
        response: "🎮 Scam-Quest is our interactive game! You read job cards and decide 'Trust It' or 'Report It'. Earn badges like 🏆 Perfect Detector and 🛡️ Fraud Buster. Go to the Dashboard → Play Scam-Quest to try it!"
    },
    {
        triggers: ["password", "account", "login", "signup", "register"],
        response: "🔑 SafeHire passwords must have:\n• At least 8 characters\n• 1 uppercase letter (A-Z)\n• 1 lowercase letter (a-z)\n• 1 number (0-9)\n• 1 special character (@$!%*?&)\n\nYour data is stored with SHA-256 hashing for security."
    },
    {
        triggers: ["hello", "hi", "hey", "namaste", "good morning", "hii"],
        response: "👋 Hello! I'm SafeBot. I can help you with:\n• Spotting job scams\n• Verifying companies\n• What to do if scammed\n• How SafeHire works\n\nWhat would you like to know?"
    },
    {
        triggers: ["thank", "thanks", "ok", "okay", "got it", "understood"],
        response: "😊 You're welcome! Stay safe and always verify before you apply. Remember: if it sounds too good to be true, it probably is!"
    }
];

// Default fallback response
const FALLBACK = "🤔 I'm not sure about that. Try asking:\n• 'What are red flags?'\n• 'How to verify a company?'\n• 'What to do if scammed?'\n\nOr check the FAQ section on this page!";

// ── Match user input to a rule ──
function getBotResponse(userText) {
    const lower = userText.toLowerCase();

    for (const rule of BOT_RULES) {
        // Check if any trigger keyword appears in the user's message
        const matched = rule.triggers.some(keyword => lower.includes(keyword));
        if (matched) return rule.response;
    }

    return FALLBACK;
}

// ── Add a message bubble to the chat window ──
function addMessage(text, sender) {
    // sender: 'bot' or 'user'
    const chatWindow = document.getElementById('chatWindow');

    const msgDiv = document.createElement('div');
    msgDiv.className = `msg ${sender}`;

    const avatar = document.createElement('div');
    avatar.className = 'msg-avatar';
    avatar.textContent = sender === 'bot' ? '🤖' : '👤';

    const bubble = document.createElement('div');
    bubble.className = 'msg-bubble';
    // Use pre-wrap to respect newlines in bot responses
    bubble.style.whiteSpace = 'pre-wrap';
    bubble.textContent = text;

    msgDiv.appendChild(avatar);
    msgDiv.appendChild(bubble);
    chatWindow.appendChild(msgDiv);

    // Auto-scroll to latest message
    chatWindow.scrollTop = chatWindow.scrollHeight;
}

// ── Send message (called by button or Enter key) ──
function sendMessage() {
    const input = document.getElementById('chatInput');
    const userText = input.value.trim();

    if (!userText) return;

    // Display user message
    addMessage(userText, 'user');
    input.value = '';

    // Simulate a short typing delay before bot responds
    setTimeout(() => {
        const response = getBotResponse(userText);
        addMessage(response, 'bot');
    }, 500);
}

// ── Quick reply chip handler ──
function quickReply(text) {
    document.getElementById('chatInput').value = text;
    sendMessage();
}