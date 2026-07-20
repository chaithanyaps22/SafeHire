/*
 * SafeHire – Scam-Quest Game Logic (game.js)
 *
 * How it works:
 * - Users see a job card one at a time.
 * - They click "Trust It" or "Report It".
 * - If correct: +10 points. If wrong: -5 points.
 * - After all cards, badges are awarded based on score.
 * - Badges are saved to the user profile via /api/save-badge.
 *
 * Each card is based on EMSCAD dataset red-flag patterns.
 * The "explanation" field teaches users WHY a job is fake/real.
 */

// ── Sample Job Cards (10 total) ──
// Each card: title, company, salary, description, isScam (bool), explanation
const JOB_CARDS = [
    {
        title: "Data Entry Operator",
        company: "??",            // No company name = red flag
        salary: "₹50,000/week",   // Unrealistic for entry level
        description: "URGENT! Work from home, no experience needed. Earn ₹50,000 every week. WhatsApp us immediately: 9876543210. Limited slots only!",
        tags: ["Work from Home", "Urgent", "No Experience"],
        isScam: true,
        explanation: "🚨 SCAM! Red flags: no company name, unrealistic salary (₹50K/week for data entry), WhatsApp-only contact, and pressure words like 'URGENT' and 'Limited slots'."
    },
    {
        title: "Software Engineering Intern",
        company: "Infosys Ltd.",
        salary: "₹15,000/month",
        description: "Join our Bangalore office as a software intern. You will work on real projects using Python and Java. Apply via careers.infosys.com. Background verification required.",
        tags: ["Official Portal", "Verified Company"],
        isScam: false,
        explanation: "✅ LEGITIMATE! Green flags: named company (Infosys Ltd.), realistic stipend, official website link, skill requirements, and background verification mentioned."
    },
    {
        title: "Social Media Manager",
        company: "MNC Company (Confidential)",
        salary: "₹1,00,000/month",
        description: "Reputed MNC hiring immediately! No interview needed. Send your Aadhar card and bank details to apply. Registration fee of ₹500 required.",
        tags: ["No Interview", "Confidential", "Fee Required"],
        isScam: true,
        explanation: "🚨 SCAM! Red flags: 'Confidential company', asks for Aadhar & bank details, charges registration fee. Legitimate companies NEVER ask for personal documents or fees upfront."
    },
    {
        title: "UI/UX Design Intern",
        company: "Zomato",
        salary: "₹20,000/month",
        description: "Zomato's design team is looking for passionate interns who know Figma and Adobe XD. 3-month program with certificate. Apply at jobs.zomato.com.",
        tags: ["Portfolio Required", "Certificate"],
        isScam: false,
        explanation: "✅ LEGITIMATE! Real company, realistic pay, asks for relevant skills (Figma, Adobe XD), official job portal link, reasonable duration."
    },
    {
        title: "Reselling Agent",
        company: "QuickCash India",
        salary: "Unlimited earnings",
        description: "Earn unlimited money by reselling our products! No investment! Just share links on WhatsApp and Instagram. Daily payment guaranteed. Join our Telegram group!",
        tags: ["Telegram", "Unlimited Earnings"],
        isScam: true,
        explanation: "🚨 SCAM! This is a pyramid/reselling scam. Red flags: 'unlimited earnings', Telegram group, no formal company registration, and no actual skill required."
    },
    {
        title: "Content Writer Intern",
        company: "The Hindu – Digital Desk",
        salary: "₹10,000/month",
        description: "We are looking for journalism or English Honours students to write articles for our digital platform. Send your writing samples to hr@thehindu.com.",
        tags: ["Email Application", "Skill Required"],
        isScam: false,
        explanation: "✅ LEGITIMATE! Named media company, official HR email (@thehindu.com), asks for a writing sample, appropriate stipend for content writing."
    },
    {
        title: "Part-time Typing Jobs",
        company: "HomeBiz Solutions",
        salary: "₹800 per hour",
        description: "Earn ₹800 per hour just by typing! Work 2 hours daily. Free laptop provided. No qualification needed. Pay ₹299 security deposit to get your kit delivered.",
        tags: ["Free Laptop", "Security Deposit"],
        isScam: true,
        explanation: "🚨 SCAM! Red flags: absurd pay (₹800/hr for typing), 'free laptop' promise, no qualification needed, and a 'security deposit'. Real jobs pay after work, not before."
    },
    {
        title: "HR Intern",
        company: "Tata Consultancy Services",
        salary: "₹12,000/month",
        description: "TCS invites applications for HR internship. Candidates must be in final year of BBA/MBA. Shortlisted candidates will be called for virtual interview. Apply: tcs.com/careers",
        tags: ["Interview Process", "Eligibility Criteria"],
        isScam: false,
        explanation: "✅ LEGITIMATE! Major brand (TCS), clear eligibility criteria, formal interview process, official website. Checks all boxes of a real internship."
    },
    {
        title: "Online Survey Taker",
        company: "EarnEasy",
        salary: "₹5,000 per survey",
        description: "Complete online surveys and earn ₹5,000 per survey! Work in your free time. No skills or qualifications required. Join now using referral code EASY500!",
        tags: ["Referral Code", "No Skills"],
        isScam: true,
        explanation: "🚨 SCAM! No legitimate survey pays ₹5,000 per survey. The 'referral code' indicates a multi-level marketing or pyramid scheme structure."
    },
    {
        title: "Business Analyst Intern",
        company: "Deloitte India",
        salary: "₹25,000/month",
        description: "Deloitte India is hiring Business Analyst interns for a 6-month program in Mumbai. Requirement: Final year student with knowledge of Excel and SQL. Candidates shortlisted via aptitude test + interview.",
        tags: ["Aptitude Test", "Interview Round"],
        isScam: false,
        explanation: "✅ LEGITIMATE! Reputed Big-4 firm, proper selection process (aptitude + interview), clear skill requirements, realistic stipend, and specific location mentioned."
    }
];

// ── Game State ──
let currentCardIndex = 0;
let score = 0;
let correctAnswers = 0;
let totalAnswered = 0;
let badgesEarned = [];

// DOM element shortcuts
const cardContainer = document.getElementById('card-container');
const resultFeedback = document.getElementById('result-feedback');
const progressBar = document.getElementById('progress-bar');
const scoreDisplay = document.getElementById('score-display');
const nextBtn = document.getElementById('next-btn');
const gameOverPanel = document.getElementById('game-over-panel');

// ── Initialize first card ──
function initGame() {
    currentCardIndex = 0;
    score = 0;
    correctAnswers = 0;
    totalAnswered = 0;
    badgesEarned = [];
    renderCard();
}

// ── Render a single job card ──
function renderCard() {
    const card = JOB_CARDS[currentCardIndex];
    if (!card) { showGameOver(); return; }

    // Update progress bar
    const progress = ((currentCardIndex) / JOB_CARDS.length) * 100;
    progressBar.style.width = progress + '%';
    progressBar.textContent = `${currentCardIndex}/${JOB_CARDS.length}`;

    // Build tag pills HTML
    const tagsHTML = card.tags.map(tag =>
        `<span class="badge rounded-pill" style="background:#e0e7ff; color:#3730a3; font-size:0.75rem;">${tag}</span>`
    ).join(' ');

    // Render card HTML
    cardContainer.innerHTML = `
    <div class="job-card animate-in" id="jobCard">
      <div class="d-flex align-items-start justify-content-between mb-2">
        <div>
          <h5 class="fw-bold mb-0 job-title">${card.title}</h5>
          <div class="text-muted" style="font-size:0.85rem;">
            <i class="bi bi-building me-1"></i>${card.company}
          </div>
        </div>
        <div class="salary-badge">
          <i class="bi bi-currency-rupee" style="font-size:0.8rem;"></i>${card.salary}
        </div>
      </div>

      <p class="job-desc mb-3">${card.description}</p>

      <div class="mb-3">${tagsHTML}</div>

      <div class="d-flex gap-3">
        <button class="btn-trust" onclick="answer(false)">
          <i class="bi bi-hand-thumbs-up me-1"></i>Trust It
        </button>
        <button class="btn-report" onclick="answer(true)">
          <i class="bi bi-flag me-1"></i>Report It
        </button>
      </div>
    </div>
  `;

    // Hide feedback and next button
    resultFeedback.style.display = 'none';
    if (nextBtn) nextBtn.style.display = 'none';
}

// ── Handle user answer ──
// userSaidScam: true = user clicked "Report It"
function answer(userSaidScam) {
    const card = JOB_CARDS[currentCardIndex];
    const isCorrect = (userSaidScam === card.isScam);
    totalAnswered++;

    // Disable buttons after answering
    document.querySelectorAll('.btn-trust, .btn-report').forEach(btn => {
        btn.disabled = true;
        btn.style.opacity = '0.5';
    });

    if (isCorrect) {
        score += 10;
        correctAnswers++;
        showFeedback(true, card.explanation);
    } else {
        score = Math.max(0, score - 5); // Don't go below 0
        showFeedback(false, card.explanation);
    }

    // Update score display
    scoreDisplay.textContent = `Score: ${score}`;

    // Show next button
    if (nextBtn) {
        nextBtn.style.display = 'inline-block';
    }
}

// ── Show feedback panel ──
function showFeedback(isCorrect, explanation) {
    resultFeedback.style.display = 'block';
    resultFeedback.className = isCorrect
        ? 'feedback-panel feedback-correct'
        : 'feedback-panel feedback-wrong';

    resultFeedback.innerHTML = `
    <div class="fw-bold mb-1">
      ${isCorrect
            ? '<i class="bi bi-check-circle-fill me-2"></i>Correct! +10 points'
            : '<i class="bi bi-x-circle-fill me-2"></i>Wrong! -5 points'}
    </div>
    <div style="font-size:0.88rem;">${explanation}</div>
  `;
}

// ── Move to next card ──
function nextCard() {
    currentCardIndex++;
    if (currentCardIndex >= JOB_CARDS.length) {
        showGameOver();
    } else {
        renderCard();
    }
}

// ── Show game over screen with badges ──
function showGameOver() {
    cardContainer.style.display = 'none';
    resultFeedback.style.display = 'none';
    if (nextBtn) nextBtn.style.display = 'none';
    gameOverPanel.style.display = 'block';

    const accuracy = Math.round((correctAnswers / JOB_CARDS.length) * 100);

    // ── Badge logic ──
    badgesEarned = [];
    if (score >= 100) badgesEarned.push({ name: 'Perfect Detector', icon: '🏆', desc: 'Scored 100+ points' });
    if (score >= 70) badgesEarned.push({ name: 'Fraud Buster', icon: '🛡️', desc: 'Scored 70+ points' });
    if (accuracy >= 80) badgesEarned.push({ name: 'Sharp Eye', icon: '👁️', desc: '80%+ accuracy' });
    if (correctAnswers >= 5) badgesEarned.push({ name: 'Scam Slayer', icon: '⚔️', desc: '5+ correct answers' });
    if (badgesEarned.length === 0) badgesEarned.push({ name: 'Trainee', icon: '📚', desc: 'Completed the quiz' });

    // Render game over
    const badgesHTML = badgesEarned.map(b =>
        `<div class="badge-card">
      <div style="font-size:2rem;">${b.icon}</div>
      <div class="fw-semibold" style="font-size:0.85rem;">${b.name}</div>
      <div class="text-muted" style="font-size:0.75rem;">${b.desc}</div>
    </div>`
    ).join('');

    gameOverPanel.innerHTML = `
    <div class="text-center">
      <div style="font-size:3rem;">🎉</div>
      <h4 class="fw-bold mt-2">Game Over!</h4>
      <p class="text-muted">You scored <strong>${score} points</strong> with ${accuracy}% accuracy</p>

      <div class="score-summary my-3">
        <div><span class="text-success fw-bold">${correctAnswers}</span> Correct</div>
        <div><span class="text-danger fw-bold">${JOB_CARDS.length - correctAnswers}</span> Wrong</div>
        <div><span class="text-primary fw-bold">${score}</span> Points</div>
      </div>

      <h6 class="fw-bold mb-3">🏅 Badges Earned:</h6>
      <div class="badges-row">${badgesHTML}</div>

      <div id="badge-save-status" class="text-muted mt-2" style="font-size:0.8rem;"></div>

      <div class="d-flex gap-2 justify-content-center mt-4">
        <button class="btn btn-primary" style="border-radius:8px;" onclick="restartGame()">
          <i class="bi bi-arrow-repeat me-1"></i>Play Again
        </button>
        <a href="/dashboard" class="btn btn-outline-secondary" style="border-radius:8px;">
          Back to Dashboard
        </a>
      </div>
    </div>
  `;

    // Save badges to backend
    saveBadgesToServer();
}

// ── Save badges via API ──
async function saveBadgesToServer() {
    const statusEl = document.getElementById('badge-save-status');
    if (!statusEl || badgesEarned.length === 0) return;

    try {
        for (const badge of badgesEarned) {
            await fetch('/api/save-badge', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ badge: badge.name })
            });
        }
        statusEl.textContent = '✓ Badges saved to your profile!';
    } catch (err) {
        statusEl.textContent = 'Could not save badges (offline mode).';
        console.error(err);
    }
}

// ── Restart the game ──
function restartGame() {
    gameOverPanel.style.display = 'none';
    cardContainer.style.display = 'block';
    initGame();
}

// ── Start game on page load ──
document.addEventListener('DOMContentLoaded', initGame);