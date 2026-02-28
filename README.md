# 🛡️ CyberQalqon — AI Kiberxavfsizlik Yordamchisi

Sun'iy intellekt yordamida firibgarlik xabarlarini aniqlash va fuqarolarni kiberjinoyatlardan himoya qilish platformasi.

![CyberQalqon](hero.png)

## 🎯 Loyiha haqida

CyberQalqon — foydalanuvchilarga kelgan xabarlarni (screenshot yoki matn) AI yordamida tahlil qilib, firibgarliklarni (scam/fraud) aniqlaydigan veb dastur.

### Asosiy imkoniyatlar:
- 📸 **Screenshot yuklash** — Drag & Drop, fayl tanlash yoki Ctrl+V
- ✏️ **Matn kiritish** — Shubhali xabar matnini bevosita yozish
- 🤖 **AI tahlili** — Sun'iy intellekt bilan firibgarlikni aniqlash
- 📊 **Xavfsizlik shkala** — 0-100% xavfsizlik darajasi
- 🔍 **Topilgan belgilar** — Xavfli elementlarni alohida ko'rsatish
- 💡 **Tavsiyalar** — Foydalanuvchiga aniq maslahatlar
- 🌐 **3 til** — O'zbek, Rus va Ingliz tillarida ishlaydi

## 🚀 Ishga tushirish

### Lokal muhitda:
```bash
npm install
npm start
```
Brauzerda oching: `http://localhost:3000`

### Docker bilan:
```bash
docker build -t cyberqalqon .
docker run -p 3000:3000 cyberqalqon
```

## 📱 MIT App Inventor bilan ishlatish

Loyiha MIT App Inventor Web Viewer uchun to'liq optimizatsiya qilingan.

1. MIT App Inventor'da yangi loyiha oching
2. **WebViewer** komponentini qo'shing
3. WebViewer ning **HomeUrl** xususiyatiga deploy qilingan URL manzilini kiriting:
   ```
   https://your-app-name.onrender.com
   ```
4. **UsesLocation** — `false`
5. **FollowLinks** — `true`

## 🌐 Deploy qilish

### GitHub:
```bash
git init
git add .
git commit -m "Initial commit: CyberQalqon v1.0"
git branch -M main
git remote add origin https://github.com/YOUR_USERNAME/cyberqalqon.git
git push -u origin main
```

### Render.com:
1. [Render.com](https://render.com) saytida ro'yxatdan o'ting
2. **New → Web Service** bosing
3. GitHub repository'ni ulang
4. Render avtomatik `render.yaml` faylni o'qib sozlaydi
5. **Create Web Service** bosing — tayyor!

## 🗂️ Fayl tuzilmasi

```
cyberqalqon/
├── index.html      # Asosiy HTML sahifa
├── style.css       # CSS dizayn (dark mode, glassmorphism)
├── app.js          # JavaScript (AI tahlil engine)
├── server.js       # Express server (deploy uchun)
├── package.json    # Node.js konfiguratsiyasi
├── render.yaml     # Render.com deploy config
├── .gitignore      # Git ignore qoidalari
├── hero.png        # Banner rasm
├── logo.png        # Logotip
└── README.md       # Hujjatlar
```

## 📄 Litsenziya

MIT License — Erkin foydalanish mumkin.

## 👨‍💻 Muallif

CyberQalqon guruhi — O'zbekiston kiberxavfsizligi uchun.
