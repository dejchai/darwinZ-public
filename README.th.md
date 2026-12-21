[English](README.md) | [ภาษาไทย](README.th.md)

# darwinZ

สำหรับคนที่ขี้เกียจจะพิมพ์ command line แล้ว 
Portable สำหรับ Windows 10/11 x64 ,เรียกดูรายงาน VirusTotal (BYOK) 
,ต้องสมัคร API Key เอง , สมัครได้ที่ https://www.virustotal.com/ (login แล้วเลือกที่ profile)

![หน้าต่างหลักของ darwinZ](docs/images/darwinz-main.png)

## ความสามารถหลัก
- **ไฟล์เดียวแบบพกพา (Portable)**: เรียกใช้ `release/darwinZ.exe` ได้ทันทีจากโฟลเดอร์หรือแฟลชไดรฟ์ ไม่ต้องติดตั้ง `.NET` และไม่แก้ไขรีจิสทรี
- **คำนวณแฮชแบบออฟไลน์ในรอบเดียว**: คำนวณ **MD5**, **SHA-1** และ **SHA-256** พร้อมกันแบบสตรีมมิง
- **ตรวจสอบค่าอ้างอิง**: รองรับค่าแฮชเดี่ยว, แบบมีป้ายกำกับ (`SHA-256: ...`), รูปแบบ GNU และ BSD พร้อมสถานะ **Match**, **Mismatch**, **Conflict** และ **Not provided**
- **ไอคอนลอยสำหรับลากวาง**: เมื่อย่อหน้าต่าง จะแสดงไอคอนลอยสำหรับลากไฟล์มาวางหรือคลิกเพื่อกู้คืนหน้าต่าง
- **เรียกดูรายงาน VirusTotal (BYOK)**: ส่งคำขอ `GET /api/v3/files/{sha256}` เฉพาะเมื่อผู้ใช้กดตรวจสอบด้วย API Key ของตนเอง พร้อมการจัดเก็บแบบเข้ารหัสด้วย Windows DPAPI (`CurrentUser`)

## เริ่มต้นใช้งานอย่างรวดเร็ว
1. ดาวน์โหลดหรือคอมไพล์ `release/darwinZ.exe` และตรวจสอบค่า SHA-256 กับไฟล์ `release/SHA256SUMS`
2. เปิด `darwinZ.exe` แล้วลากไฟล์มาวางในหน้าต่าง (หรือกด **Add files**)
3. อ่านรายละเอียดเพิ่มเติมได้ที่ [คู่มือผู้ใช้ (TH)](docs/USER_GUIDE.th.md) | [User Guide (EN)](docs/USER_GUIDE.md)

## เอกสารประกอบ
- [คู่มือผู้ใช้ (ภาษาไทย)](docs/USER_GUIDE.th.md) | [User Guide (English)](docs/USER_GUIDE.md)
- [การติดตั้ง](docs/INSTALL.md) | [สถาปัตยกรรม](docs/ARCHITECTURE.md) | [การพัฒนา](docs/DEVELOPMENT.md) | [การทดสอบ](docs/TESTING.md) | [ความปลอดภัย](SECURITY.md)

## ข้อจำกัดด้านความปลอดภัย
- **แสดงหลักฐาน ไม่ใช่แอนติไวรัส**: ค่าแฮชที่ตรงกันยืนยันเพียงความถูกต้องเทียบกับค่าอ้างอิงที่ระบุ และรายงาน VirusTotal เป็นเพียงข้อมูลย้อนหลัง ไม่ใช่การรับประกันความปลอดภัย
- **ไม่มีการอัปโหลดไฟล์หรือเก็บข้อมูลการใช้งาน**: ระบบจะส่งเฉพาะค่า SHA-256 เมื่อผู้ใช้กด **Check VirusTotal** เท่านั้น

## ผู้พัฒนา
- **Offy-** — [GitHub Repositories](https://github.com/dejchai?tab=repositories)
