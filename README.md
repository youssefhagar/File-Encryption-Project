# ShareGuard — Hybrid File Encryption Suite

مشروع تشفير ملفات هجين (Hybrid Encryption) بنسختين: تطبيق Python مكتبي، ومحاكي ويب تفاعلي.
A hybrid file-encryption project in two parts: a Python desktop app and an interactive web simulator.

## محتويات المشروع (Project structure)

| الملف / File | الوصف / Description |
|---|---|
| `shareguard_app.py` | تطبيق Python الأصلي (CustomTkinter + cryptography) / the original desktop app |
| `web/index.html` | المحاكي على الويب، ملف واحد، بيشتغل بـ WebCrypto / the web simulator, single file |
| `requirements.txt` | مكتبات بايثون المطلوبة / Python dependencies |

## التشغيل (Run)

**Python:**
```
pip install -r requirements.txt
python shareguard_app.py
```
أول تشغيل بيولّد `public_key.pem` و `private_key.pem` جنب الملف. / The first run generates the key pair next to the script.

**Web:** افتح `web/index.html` في Chrome أو Edge أو Firefox. لو التشفير مش شغال من `file://` شغّل سيرفر محلي:
Open `web/index.html` in a modern browser. If WebCrypto is unavailable on `file://`, serve it locally:
```
cd web && python -m http.server 8000
```
ثم افتح / then open `http://localhost:8000`.

## إزاي بيشتغل (How it works)

**التشفير (Encryption)**
1. نقرأ الملف ونحسب `original_sha256` / read the file, compute SHA-256.
2. نولّد مفتاح AES عشوائي 256-bit، أو نشتقه من عبارة مرور بـ PBKDF2 / random 256-bit AES key, or PBKDF2 from a passphrase.
3. نشفّر الملف بـ AES-256-CBC مع حشو PKCS7 و IV عشوائي، ونحسب `ciphertext_sha256` / encrypt with AES-256-CBC + PKCS7 + random IV.
4. نقفل مفتاح AES بالمفتاح العام بـ RSA-2048 OAEP / wrap the AES key with the RSA public key.
5. نحفظ كل حاجة في حزمة JSON بامتداد `.sguard` / save everything as a `.sguard` JSON package.

**فك التشفير (Decryption)**
1. نفتح الحزمة ونتأكد من بنيتها / parse the package.
2. نقارن هاش الـ ciphertext بالمخزن (كشف التلاعب الأول) / verify the ciphertext hash.
3. نفك مفتاح AES بالمفتاح الخاص / unwrap the AES key with the RSA private key.
4. نفك التشفير ونشيل الحشو / AES-decrypt and remove padding.
5. نقارن هاش الملف المستعاد بالأصلي (كشف التلاعب التاني) / verify the restored file's hash.

## صيغة الحزمة (Package format)

```json
{
  "original_filename": "report.pdf",
  "iv": "<base64, 16 bytes>",
  "encrypted_aes_key": "<base64, 256 bytes>",
  "original_sha256": "<hex>",
  "ciphertext_sha256": "<hex>",
  "ciphertext": "<base64>"
}
```
الصيغة واحدة في التطبيق والمحاكي، فالحزم قابلة للتبادل لو المفتاح الخاص هو هو.
The format is identical in both parts, so packages are interchangeable with the same private key.

## مصطلحات (Glossary)

| English | العربي |
|---|---|
| Symmetric encryption (AES) | تشفير متماثل: نفس المفتاح للتشفير والفك |
| Asymmetric encryption (RSA) | تشفير غير متماثل: مفتاح عام وخاص |
| IV (Initialization Vector) | قيمة ابتدائية عشوائية تخلي نفس الملف يتشفر مختلف كل مرة |
| PKCS7 padding | حشو لتكملة آخر بلوك لمضاعف 16 بايت |
| OAEP | حشو عشوائي قبل RSA، أقصى رسالة 190 بايت مع RSA-2048 |
| SHA-256 | دالة هاش اتجاه واحد، بصمة 256-bit |
| Avalanche effect | تغيير بسيط في الأصل يغيّر البصمة كلها |
| PBKDF2 / Salt | اشتقاق مفتاح من عبارة مرور بتكرار 100,000 مرة مع ملح عشوائي |
| PEM / PKCS8 / SPKI | صيغ تخزين المفاتيح |
| Confidentiality / Integrity | السرية / السلامة |

## ملاحظات أمنية للتطوير (Security notes)

- AES-CBC لا يوفر Authentication. الأفضل AES-GCM أو إضافة HMAC. / CBC alone is unauthenticated; prefer AES-GCM or add an HMAC.
- هاش SHA-256 داخل الحزمة مش توقيع رقمي؛ أي حد معاه المفتاح العام يقدر يصنع حزمة جديدة. استخدم RSA-PSS أو Ed25519 لإثبات المرسل. / The embedded hash is not a signature; use RSA-PSS or Ed25519 for sender authenticity.
- المفتاح الخاص محفوظ بدون كلمة سر. شفّره في الاستخدام الحقيقي. / The private key is stored unencrypted; protect it in real use.
