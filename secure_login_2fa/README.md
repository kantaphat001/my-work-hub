# SecureAuth Guard (Website Login + Mobile QR 2FA)

ระบบล็อกอินเว็บไซต์พร้อมสร้างบัญชีใหม่ และการยืนยันตัวตนสองชั้น (2FA) ด้วยการสแกน QR Code จากมือถือแล้วกดยืนยันบนมือถือ

## วิธีรันเซิร์ฟเวอร์ (รองรับการสแกนจากมือถือใน Wi-Fi เดียวกัน)
```powershell
cd C:\Users\PC02\.gemini\antigravity\scratch\secure_login_2fa
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000
```
1. เปิดเบราว์เซอร์บนคอมพิวเตอร์ไปที่ `http://127.0.0.1:8000`
2. ล็อกอินด้วยชื่อผู้ใช้งานและรหัสผ่าน (หรือกด **"สร้างบัญชีใหม่"** เพื่อสมัครสมาชิก)
3. หน้าถัดไปจะแสดง QR Code ให้ใช้กล้องมือถือ (ใน Wi-Fi เดียวกัน) สแกนแล้วกด **"ยืนยันเข้าสู่ระบบ"** บนมือถือ จากนั้นหน้าคอมพิวเตอร์จะเข้าสู่หน้า Dashboard อัตโนมัติ

### บัญชีทดสอบเริ่มต้น
- **Username:** `demo`
- **Password:** `Demo@Secure2026!`

## วิธีรันการทดสอบความปลอดภัย
```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
