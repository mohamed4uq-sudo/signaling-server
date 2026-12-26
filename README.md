# خادم الإشارة — signaling-server

خادم صغير لتبادل إشارات مكالمة WebRTC بين تلفونين أندرويد.
الصوت نفسه ما بيمر بالخادم؛ الخادم بس بيوصّل رسائل البداية:
`offer` و`answer` و`ice-candidate` و`hangup`.

## التشغيل محلياً

```bash
npm install
npm start
```

الفحص: افتح `http://localhost:3000/health`

## النشر على Render

1. ارفع المجلد ده لمستودع GitHub.
2. في Render اختر **New → Web Service** واربط المستودع.
3. Build Command: `npm install`
4. Start Command: `npm start`
5. بعد النشر بيطلع رابط زي `https://signaling-server.onrender.com`
6. رابط الـWebSocket البستخدمو التطبيق:
   `wss://signaling-server.onrender.com`

> الخطة المجانية في Render ممكن تنام عند الخمول، وأول اتصال بعد النوم بياخد وقت أطول.

## طريقة الاستخدام من التطبيق

كل تلفون يتصل، وبعدين يرسل:

```json
{"type":"join","roomId":"room-123"}
```

الرد:

```json
{"type":"joined","roomId":"room-123","peers":1}
```

بعدها أي رسالة من الأنواع دي بتتوصل للتلفون التاني في نفس الغرفة:

- `call`
- `accept`
- `reject`
- `offer`
- `answer`
- `ice-candidate`
- `hangup`

الغرفة بتستوعب تلفونين بس. التالت بيجيهو `room-full`.

## Email OTP (Hamsa)
- `POST /auth/request-otp` {email} -> {ok, requestId}; sends a 6-digit
  code (no links), text+HTML. No Firestore write. Re-requesting within
  60s returns the same requestId (`reused:true`) instead of 429.
  Provider order, all HTTPS: Gmail API first (aligned SPF/DKIM, inbox),
  then Mailjet (one retry on transient failure); Gmail SMTP only when
  neither is configured (Render free blocks SMTP ports).
- `POST /auth/verify-otp` {requestId, code} -> {ok, email, signInLink};
  503 `login_not_configured` (code stays usable) when the Firebase
  service account is missing. 429 carries `retryAfter` seconds.
- `GET /auth/health` -> which providers are configured (booleans only).
- Render env: `GMAIL_API_CLIENT_ID`, `GMAIL_API_CLIENT_SECRET`,
  `GMAIL_API_REFRESH_TOKEN`, `GMAIL_SENDER_EMAIL` (preferred), and/or
  `MAILJET_API_KEY`, `MAILJET_SECRET_KEY`, `MAILJET_SENDER_EMAIL`;
  optional `OTP_PEPPER`, and for minting the Firebase link
  `FIREBASE_SERVICE_ACCOUNT_JSON` + `FIREBASE_PROJECT=hamsa-hamdi-app`.
- Limits: 60s between sends, 6/hour, 10/day per email; code 10 min, 5 tries.
