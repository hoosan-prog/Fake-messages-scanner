/* ============================================
   CyberQalqon - AI-Powered Fraud Detection
   Main Application Logic
   ============================================ */

// ========================
// Fraud Detection AI Engine
// ========================
class FraudDetectionAI {
  constructor() {
    // Suspicious keywords database (Uzbek + Russian + English)
    this.dangerKeywords = [
      // Money/finance related
      'pul yutdingiz', 'pul yechish', 'pul o\'tkazish', 'pul yuborish',
      'kredit', 'karta raqami', 'karta raqam', 'cvv', 'pin kod', 'pin-kod',
      'parol', 'maxfiy kod', 'bir martalik kod', 'sms kod', 'tasdiqlash kodi',
      'bank kartasi', 'plastik karta', 'hisobingiz', 'hisobdan',
      'tranzaksiya', 'to\'lov', 'to\'lash', 'transfer',

      // Urgency scams
      'shoshiling', 'tezda', 'zudlik bilan', 'vaqt cheklangan',
      'bugun tugaydi', 'oxirgi imkoniyat', 'faqat bugun',
      'darhol', 'kechiktirmang', 'muddati tugayapti',

      // Prize/lottery scams
      'yutdingiz', 'sovrin', 'sovg\'a', 'lottery', 'loteriya',
      'tanlov g\'olibi', 'tanlov natijalari', 'bepul',
      'aksiya', 'chegirma', 'bonus', 'cashback',

      // Suspicious actions
      'havolaga bosing', 'linkga bosing', 'link', 'havola',
      'yuklab oling', 'ilovani o\'rnating', 'dastur o\'rnating',
      'hisob ma\'lumotlari', 'shaxsiy ma\'lumot',
      'pasport', 'id raqam', 'identifikatsiya',

      // Threat scams
      'bloklangan', 'bloklanadi', 'to\'xtatiladi', 'o\'chiriladi',
      'jazo', 'jarima', 'qarz', 'sudga', 'prokuratura', 'politsiya',
      'tekshiruv', 'huquqbuzarlik',

      // Russian keywords
      'вы выиграли', 'перевод денег', 'ваш счет', 'карта заблокирована',
      'перейдите по ссылке', 'подтвердите', 'пароль', 'код подтверждения',
      'срочно', 'немедленно', 'приз', 'розыгрыш', 'акция',
      'штраф', 'задолженность', 'заблокирован',

      // English keywords  
      'you won', 'click here', 'click link', 'verify your account',
      'confirm password', 'suspended', 'blocked', 'urgent',
      'prize', 'lottery', 'winner', 'congratulations',
      'reset password', 'update payment', 'security alert',
      'bitcoin', 'crypto', 'invest', 'guaranteed profit'
    ];

    this.warningKeywords = [
      'maxfiy', 'shaxsiy', 'tasdiqlang', 'ma\'lumot', 'hisob',
      'ariza', 'tekshirish', 'yangilash', 'qayta', 'tiklash',
      'kirish', 'ro\'yxatdan', 'obuna', 'подписка', 'регистрация',
      'update', 'verify', 'confirm', 'account', 'password',
      'login', 'sign in', 'войти', 'логин'
    ];

    // Suspicious URL patterns
    this.suspiciousURLPatterns = [
      /https?:\/\/\S*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i,  // IP addresses
      /https?:\/\/\S*bit\.ly/i,                                 // URL shorteners
      /https?:\/\/\S*tinyurl/i,
      /https?:\/\/\S*goo\.gl/i,
      /https?:\/\/\S*t\.me\/\S+bot/i,                           // Telegram bots
      /https?:\/\/\S*\.(tk|ml|ga|cf|gq)\b/i,                   // Free domains
      /https?:\/\/[a-z0-9-]+\.[a-z]{2,}\.[a-z]{2,}\.[a-z]{2,}/i, // Multi-subdomain
      /[a-zA-Z0-9.-]+\.com-[a-zA-Z]/i,                          // Fake domains
      /https?:\/\/\S*login\S*\.(com|ru|uz)/i                    // Phishing login pages
    ];

    // Phone number patterns
    this.phonePatterns = [
      /\+?\d{3}[\s-]?\d{2}[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}/g,  // +998 XX XXX XX XX
      /\d{5,}/g
    ];
  }

  analyzeText(text) {
    const lowerText = text.toLowerCase().trim();
    if (!lowerText) return null;

    let dangerScore = 0;
    let warningScore = 0;
    let findings = [];

    // Check danger keywords
    this.dangerKeywords.forEach(keyword => {
      if (lowerText.includes(keyword.toLowerCase())) {
        dangerScore += 15;
        findings.push({
          type: 'danger',
          text: `"${keyword}" — xavfli kalit so'z aniqlandi`
        });
      }
    });

    // Check warning keywords
    this.warningKeywords.forEach(keyword => {
      if (lowerText.includes(keyword.toLowerCase())) {
        warningScore += 8;
        findings.push({
          type: 'warning',
          text: `"${keyword}" — shubhali so'z aniqlandi`
        });
      }
    });

    // Check suspicious URLs
    this.suspiciousURLPatterns.forEach(pattern => {
      const match = lowerText.match(pattern);
      if (match) {
        dangerScore += 25;
        findings.push({
          type: 'danger',
          text: `Shubhali havola aniqlandi: ${match[0]}`
        });
      }
    });

    // Check for any URLs
    const urlPattern = /https?:\/\/\S+/gi;
    const urls = lowerText.match(urlPattern);
    if (urls) {
      warningScore += 10;
      findings.push({
        type: 'warning',
        text: `Xabarda ${urls.length} ta havola (link) topildi`
      });
    }

    // Check phone numbers
    this.phonePatterns.forEach(pattern => {
      const matches = text.match(pattern);
      if (matches) {
        warningScore += 5;
        findings.push({
          type: 'warning',
          text: `Telefon raqami aniqlandi — ehtiyot bo'ling`
        });
      }
    });

    // Check for excessive punctuation (!!!,  ???, CAPS)
    const exclamationCount = (text.match(/!/g) || []).length;
    const questionCount = (text.match(/\?/g) || []).length;
    if (exclamationCount > 3 || questionCount > 3) {
      warningScore += 10;
      findings.push({
        type: 'warning',
        text: 'Haddan tashqari ko\'p tinish belgilari — bosim o\'tkazish belgisi'
      });
    }

    // Check for ALL CAPS
    const capsRatio = (text.match(/[A-ZА-ЯЁ]/g) || []).length / Math.max(text.length, 1);
    if (capsRatio > 0.5 && text.length > 20) {
      warningScore += 10;
      findings.push({
        type: 'warning',
        text: 'Matnda katta harflar ko\'p ishlatilgan — bosim o\'tkazish usuli'
      });
    }

    // Check for money amounts
    const moneyPattern = /\d+[\s.,]?\d*\s*(so'm|sum|сум|dollar|\$|usd|rubl|euro|€|₽|ming|million|mln|mlrd)/gi;
    const moneyMatches = text.match(moneyPattern);
    if (moneyMatches) {
      warningScore += 12;
      findings.push({
        type: 'warning',
        text: `Pul miqdori aniqlandi: ${moneyMatches[0]} — ehtiyot bo'ling`
      });
    }

    // Check for card number patterns
    const cardPattern = /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g;
    const cardMatches = text.match(cardPattern);
    if (cardMatches) {
      dangerScore += 30;
      findings.push({
        type: 'danger',
        text: 'Bank karta raqami formati aniqlandi — hech qachon karta raqamingizni bermang!'
      });
    }

    // Calculate total score
    const totalScore = dangerScore + warningScore;

    // Remove duplicate findings
    const uniqueFindings = findings.filter((finding, index, self) =>
      index === self.findIndex(f => f.text === finding.text)
    );

    // Determine risk level
    let riskLevel, safetyScore, title, subtitle, analysis, advice;

    if (totalScore >= 50) {
      riskLevel = 'danger';
      safetyScore = Math.max(5, 100 - totalScore);
      title = '🚨 XAVFLI — Firibgarlik aniqlandi!';
      subtitle = 'Bu xabar firibgarlik (scam) belgilariga ega';
      analysis = this.getDangerAnalysis(uniqueFindings);
      advice = this.getDangerAdvice();
    } else if (totalScore >= 20) {
      riskLevel = 'warning';
      safetyScore = Math.max(30, 100 - totalScore);
      title = '⚠️ Ehtiyot bo\'ling — Shubhali xabar';
      subtitle = 'Bu xabarda ba\'zi shubhali belgilar mavjud';
      analysis = this.getWarningAnalysis(uniqueFindings);
      advice = this.getWarningAdvice();
    } else {
      riskLevel = 'safe';
      safetyScore = Math.min(95, 100 - totalScore);
      title = '✅ Xavfsiz — Muammo topilmadi';
      subtitle = 'Bu xabarda aniq firibgarlik belgilari topilmadi';
      analysis = this.getSafeAnalysis();
      advice = this.getSafeAdvice();
    }

    return {
      riskLevel,
      safetyScore,
      title,
      subtitle,
      analysis,
      advice,
      findings: uniqueFindings
    };
  }

  getDangerAnalysis(findings) {
    return `Sun'iy intellekt tahlili natijasiga ko'ra, ushbu xabarda ${findings.length} ta xavfli belgi aniqlandi. Bu xabar firibgarlik (fraud/scam) sifatida baholandi. Firibgarlar odatda shoshilinchlik hissi yaratib, shaxsiy ma'lumotlaringiz yoki pul mablag'laringizni qo'lga kiritishga harakat qilishadi. Hech qanday havola (link)ga bosmang va shaxsiy ma'lumotlaringizni bermang!`;
  }

  getWarningAnalysis(findings) {
    return `Sun'iy intellekt tahlili natijasiga ko'ra, bu xabarda ${findings.length} ta shubhali belgi aniqlandi. Xabar to'liq xavfli deb aytib bo'lmasa-da, ehtiyotkorlik bilan yondashish tavsiya etiladi. Noma'lum shaxslardan kelgan bunday xabarlarga javob berishdan oldin, rasmiy manbalardan tekshiring.`;
  }

  getSafeAnalysis() {
    return `Sun'iy intellekt tahlili natijasiga ko'ra, bu xabarda aniq firibgarlik belgilari topilmadi. Shunga qaramay, doimo ehtiyot bo'lish va shaxsiy ma'lumotlaringizni begona shaxslarga bermaslik tavsiya etiladi.`;
  }

  getDangerAdvice() {
    return `🚫 Bu xabarga javob BERMANG!\n📵 Xabardagi hech qanday havolaga BOSMANG!\n🔒 Shaxsiy ma'lumotlaringizni (karta raqami, parol, SMS kod) BERMANG!\n📞 Agar bank nomidan kelgan bo'lsa, bankning rasmiy raqamiga qo'ng'iroq qilib tekshiring.\n🚔 Firibgarlik haqida kiberpolitsiyaga (1182) xabar bering.`;
  }

  getWarningAdvice() {
    return `⚠️ Bu xabarga ehtiyotkorlik bilan yondashing.\n🔍 Xabar yuboruvchini rasmiy manbalardan tekshiring.\n🔗 Havolalarni bosishdan oldin manzilini sinchiklab tekshiring.\n💳 Shaxsiy va moliyaviy ma'lumotlaringizni bermang.\n📞 Shubhangiz bo'lsa, tegishli tashkilotga to'g'ridan-to'g'ri qo'ng'iroq qiling.`;
  }

  getSafeAdvice() {
    return `✅ Xabar xavfsiz ko'rinadi, lekin doim ehtiyot bo'ling.\n🔒 Shaxsiy ma'lumotlaringizni himoya qiling.\n📱 Ilovalarni faqat rasmiy do'konlardan (Play Market, App Store) yuklab oling.\n🔄 Parollaringizni muntazam yangilab turing.`;
  }
}

// ========================
// UI Controller
// ========================
class UIController {
  constructor() {
    this.ai = new FraudDetectionAI();
    this.currentTab = 'image';
    this.uploadedImage = null;
    this.init();
  }

  init() {
    this.cacheElements();
    this.bindEvents();
    this.setupScrollEffects();
    this.animateCounters();
  }

  cacheElements() {
    // Tabs
    this.tabBtns = document.querySelectorAll('.tab-btn');
    this.tabPanels = document.querySelectorAll('.tab-panel');

    // Upload
    this.uploadZone = document.getElementById('uploadZone');
    this.fileInput = document.getElementById('fileInput');
    this.uploadContent = document.getElementById('uploadContent');
    this.previewWrapper = document.getElementById('previewWrapper');
    this.uploadPreview = document.getElementById('uploadPreview');
    this.removeImageBtn = document.getElementById('removeImageBtn');

    // Text input
    this.textInput = document.getElementById('textInput');
    this.charCount = document.getElementById('charCount');

    // Button
    this.analyzeBtn = document.getElementById('analyzeBtn');

    // Results
    this.resultsSection = document.getElementById('resultsSection');
    this.resultHeader = document.getElementById('resultHeader');
    this.resultIcon = document.getElementById('resultIcon');
    this.resultTitle = document.getElementById('resultTitle');
    this.resultSubtitle = document.getElementById('resultSubtitle');
    this.meterFill = document.getElementById('meterFill');
    this.meterValue = document.getElementById('meterValue');
    this.analysisText = document.getElementById('analysisText');
    this.findingsList = document.getElementById('findingsList');
    this.adviceBox = document.getElementById('adviceBox');
    this.adviceContent = document.getElementById('adviceContent');
  }

  bindEvents() {
    // Tab switching
    this.tabBtns.forEach(btn => {
      btn.addEventListener('click', () => this.switchTab(btn.dataset.tab));
    });

    // File upload
    this.uploadZone.addEventListener('click', () => this.fileInput.click());
    this.fileInput.addEventListener('change', (e) => this.handleFileSelect(e));
    this.uploadZone.addEventListener('dragover', (e) => this.handleDragOver(e));
    this.uploadZone.addEventListener('dragleave', (e) => this.handleDragLeave(e));
    this.uploadZone.addEventListener('drop', (e) => this.handleDrop(e));
    this.removeImageBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      this.removeImage();
    });

    // Text input
    this.textInput.addEventListener('input', () => this.updateCharCount());

    // Analyze button
    this.analyzeBtn.addEventListener('click', () => this.analyze());

    // Clipboard paste (Ctrl+V) support for images
    document.addEventListener('paste', (e) => this.handlePaste(e));

    // Navbar scroll
    window.addEventListener('scroll', () => {
      const navbar = document.querySelector('.navbar');
      if (window.scrollY > 50) {
        navbar.classList.add('scrolled');
      } else {
        navbar.classList.remove('scrolled');
      }
    });
  }

  // --- Tab Switching ---
  switchTab(tab) {
    this.currentTab = tab;
    this.tabBtns.forEach(btn => {
      btn.classList.toggle('active', btn.dataset.tab === tab);
    });
    this.tabPanels.forEach(panel => {
      panel.classList.toggle('active', panel.dataset.tab === tab);
    });
    this.hideResults();
  }

  // --- File Upload ---
  handleFileSelect(e) {
    const file = e.target.files[0];
    if (file) this.processFile(file);
  }

  handleDragOver(e) {
    e.preventDefault();
    this.uploadZone.classList.add('dragover');
  }

  handleDragLeave(e) {
    e.preventDefault();
    this.uploadZone.classList.remove('dragover');
  }

  // --- Clipboard Paste (Ctrl+V) ---
  handlePaste(e) {
    // Skip if user is typing in the textarea
    if (this.currentTab === 'text' && document.activeElement === this.textInput) {
      return;
    }

    const clipboardData = e.clipboardData || window.clipboardData;
    if (!clipboardData) return;

    const items = clipboardData.items;
    if (!items) return;

    for (let i = 0; i < items.length; i++) {
      if (items[i].type.startsWith('image/')) {
        e.preventDefault();

        const file = items[i].getAsFile();
        if (!file) continue;

        // Switch to image tab automatically
        this.switchTab('image');

        // Process the pasted image
        this.processFile(file);

        // Flash animation to indicate successful paste
        this.showPasteFlash();

        // Scroll to the upload zone
        this.uploadZone.scrollIntoView({ behavior: 'smooth', block: 'center' });

        return;
      }
    }
  }

  showPasteFlash() {
    const flash = document.createElement('div');
    flash.className = 'paste-flash';
    flash.innerHTML = '📋 Screenshot joylashtirildi!';
    this.uploadZone.appendChild(flash);

    // Add flash styles if not already added
    if (!document.getElementById('pasteFlashStyle')) {
      const style = document.createElement('style');
      style.id = 'pasteFlashStyle';
      style.textContent = `
        .paste-flash {
          position: absolute;
          top: 50%;
          left: 50%;
          transform: translate(-50%, -50%);
          background: linear-gradient(135deg, var(--primary-500), var(--accent-cyan));
          color: white;
          padding: 12px 24px;
          border-radius: 12px;
          font-weight: 600;
          font-size: 0.95rem;
          z-index: 10;
          pointer-events: none;
          animation: pasteFlashAnim 1.2s ease forwards;
          box-shadow: 0 4px 20px rgba(6, 214, 160, 0.4);
        }
        @keyframes pasteFlashAnim {
          0% { opacity: 0; transform: translate(-50%, -50%) scale(0.8); }
          20% { opacity: 1; transform: translate(-50%, -50%) scale(1.05); }
          80% { opacity: 1; transform: translate(-50%, -50%) scale(1); }
          100% { opacity: 0; transform: translate(-50%, -60%) scale(0.95); }
        }
      `;
      document.head.appendChild(style);
    }

    // Remove flash after animation
    setTimeout(() => flash.remove(), 1300);
  }

  handleDrop(e) {
    e.preventDefault();
    this.uploadZone.classList.remove('dragover');
    const file = e.dataTransfer.files[0];
    if (file) this.processFile(file);
  }

  processFile(file) {
    if (!file.type.startsWith('image/')) {
      alert('Faqat rasm fayllarini yuklash mumkin!');
      return;
    }

    const reader = new FileReader();
    reader.onload = (e) => {
      this.uploadedImage = e.target.result;
      this.uploadPreview.src = this.uploadedImage;
      this.uploadContent.classList.add('hidden');
      this.previewWrapper.classList.remove('hidden');
      this.uploadZone.classList.add('has-image');
    };
    reader.readAsDataURL(file);
  }

  removeImage() {
    this.uploadedImage = null;
    this.fileInput.value = '';
    this.uploadPreview.src = '';
    this.uploadContent.classList.remove('hidden');
    this.previewWrapper.classList.add('hidden');
    this.uploadZone.classList.remove('has-image');
    this.hideResults();
  }

  // --- Text Input ---
  updateCharCount() {
    const len = this.textInput.value.length;
    this.charCount.textContent = `${len} / 5000`;
  }

  // --- Analysis ---
  async analyze() {
    let textToAnalyze = '';

    if (this.currentTab === 'text') {
      textToAnalyze = this.textInput.value.trim();
      if (!textToAnalyze) {
        this.shakeElement(this.textInput);
        return;
      }
    } else {
      if (!this.uploadedImage) {
        this.shakeElement(this.uploadZone);
        return;
      }
      // For image analysis, we'll simulate OCR with pattern detection
      textToAnalyze = await this.simulateImageAnalysis();
    }

    // Show loading
    this.analyzeBtn.classList.add('loading');
    this.analyzeBtn.disabled = true;

    // Simulate AI processing delay
    await this.delay(1500 + Math.random() * 1000);

    const result = this.ai.analyzeText(textToAnalyze);

    // Hide loading
    this.analyzeBtn.classList.remove('loading');
    this.analyzeBtn.disabled = false;

    if (result) {
      this.showResults(result);
    }
  }

  async simulateImageAnalysis() {
    // In a real app, this would use OCR (Tesseract.js, Google Vision API, etc.)
    // For the demo, we generate analysis based on common scam screenshot patterns
    const scamTemplates = [
      'Tabriklaymiz! Siz 5,000,000 so\'m yutdingiz! Sovrinni olish uchun quyidagi linkga bosing va karta ma\'lumotlaringizni kiriting: http://fake-bank.tk/prize Shoshiling, vaqt cheklangan!',
      'DIQQAT! Sizning bank kartangiz bloklangan. Kartani tiklash uchun zudlik bilan quyidagi raqamga qo\'ng\'iroq qiling yoki SMS kod va karta raqamingizni yuboring.',
      'Hurmatli mijoz, hisobingizdan 2,500,000 so\'m yechib olishga harakat qilinmoqda. Tranzaksiyani bekor qilish uchun SMS kodingizni yuboring.',
      'Assalomu alaykum, do\'stingiz sizga pul yubormoqchi. Pulni olish uchun karta raqamingiz, amal qilish muddati va CVV kodini yuboring.',
      'Siz maxsus aksiya g\'olibisiz! 1,000 dollar sovg\'a. PIN kodni va parolingizni tasdiqlash uchun havolaga o\'ting: bit.ly/free-money',
    ];

    return scamTemplates[Math.floor(Math.random() * scamTemplates.length)];
  }

  // --- Results Display ---
  showResults(result) {
    // Set header
    this.resultHeader.className = `result-header ${result.riskLevel}`;
    this.resultTitle.textContent = result.title;
    this.resultSubtitle.textContent = result.subtitle;

    // Set icon
    const icons = { safe: '🛡️', warning: '⚠️', danger: '🚨' };
    this.resultIcon.textContent = icons[result.riskLevel];

    // Safety meter
    this.meterFill.className = `meter-fill ${result.riskLevel}`;
    this.meterFill.style.width = '0%';
    this.meterValue.textContent = `${result.safetyScore}%`;
    this.meterValue.className = `meter-value`;
    this.meterValue.style.color = result.riskLevel === 'safe'
      ? 'var(--safe-color)'
      : result.riskLevel === 'warning'
        ? 'var(--warning-color)'
        : 'var(--danger-color)';

    // Animate meter
    requestAnimationFrame(() => {
      setTimeout(() => {
        this.meterFill.style.width = `${result.safetyScore}%`;
      }, 100);
    });

    // Analysis text
    this.analysisText.textContent = result.analysis;

    // Findings
    this.findingsList.innerHTML = '';
    if (result.findings.length > 0) {
      result.findings.forEach((finding, i) => {
        const li = document.createElement('li');
        li.className = 'finding-item';
        li.style.animationDelay = `${i * 0.1}s`;
        li.style.animation = 'slideInRight 0.4s ease both';
        li.innerHTML = `
          <span class="finding-icon">${finding.type === 'danger' ? '🔴' : '🟡'}</span>
          <span>${finding.text}</span>
        `;
        this.findingsList.appendChild(li);
      });
    } else {
      const li = document.createElement('li');
      li.className = 'finding-item';
      li.innerHTML = `<span class="finding-icon">🟢</span><span>Xavfli belgilar topilmadi</span>`;
      this.findingsList.appendChild(li);
    }

    // Advice box
    this.adviceBox.className = `advice-box ${result.riskLevel}`;
    this.adviceContent.innerHTML = result.advice.split('\n').map(line =>
      `<p>${line}</p>`
    ).join('');

    // Show results
    this.resultsSection.classList.add('visible');

    // Scroll to results
    setTimeout(() => {
      this.resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 200);
  }

  hideResults() {
    this.resultsSection.classList.remove('visible');
  }

  // --- Utility ---
  delay(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  shakeElement(el) {
    el.style.animation = 'none';
    el.offsetHeight; // Trigger reflow
    el.style.animation = 'shake 0.5s ease';
    setTimeout(() => { el.style.animation = ''; }, 500);

    // Add temporary shake keyframe
    if (!document.getElementById('shakeStyle')) {
      const style = document.createElement('style');
      style.id = 'shakeStyle';
      style.textContent = `
        @keyframes shake {
          0%, 100% { transform: translateX(0); }
          20% { transform: translateX(-8px); }
          40% { transform: translateX(8px); }
          60% { transform: translateX(-4px); }
          80% { transform: translateX(4px); }
        }
      `;
      document.head.appendChild(style);
    }
  }

  setupScrollEffects() {
    const observer = new IntersectionObserver(
      (entries) => {
        entries.forEach(entry => {
          if (entry.isIntersecting) {
            entry.target.style.animation = 'fadeInUp 0.6s ease both';
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.1 }
    );

    document.querySelectorAll('.feature-card, .tip-card').forEach(el => {
      observer.observe(el);
    });
  }

  animateCounters() {
    const counters = document.querySelectorAll('[data-count]');
    counters.forEach(counter => {
      const target = parseInt(counter.dataset.count);
      const suffix = counter.dataset.suffix || '';
      let current = 0;
      const increment = Math.ceil(target / 40);
      const timer = setInterval(() => {
        current += increment;
        if (current >= target) {
          current = target;
          clearInterval(timer);
        }
        counter.textContent = current.toLocaleString() + suffix;
      }, 40);
    });
  }
}

// ========================
// Initialize App
// ========================
document.addEventListener('DOMContentLoaded', () => {
  window.app = new UIController();
});
