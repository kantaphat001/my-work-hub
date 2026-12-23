document.addEventListener("DOMContentLoaded", () => {
  const pwInput = document.getElementById("register-password");
  const fill = document.getElementById("strength-fill");
  const text = document.getElementById("strength-text");

  if (pwInput && fill && text) {
    pwInput.addEventListener("input", () => {
      const val = pwInput.value;
      let score = 0;
      if (val.length >= 10) score++;
      if (/[A-Z]/.test(val)) score++;
      if (/[a-z]/.test(val)) score++;
      if (/[0-9]/.test(val)) score++;
      if (/[^A-Za-z0-9]/.test(val)) score++;

      const pct = (score / 5) * 100;
      fill.style.width = `${pct}%`;

      if (val.length === 0) {
        text.textContent = "ต้องยาวอย่างน้อย 10 ตัวอักษร (พิมพ์ใหญ่, พิมพ์เล็ก, ตัวเลข, อักขระพิเศษ)";
        fill.style.backgroundColor = "#334155";
      } else if (score <= 2) {
        text.textContent = "ความปลอดภัย: อ่อน (Weak)";
        fill.style.backgroundColor = "#ef4444";
      } else if (score <= 4) {
        text.textContent = "ความปลอดภัย: ปานกลาง (Medium)";
        fill.style.backgroundColor = "#f59e0b";
      } else {
        text.textContent = "ความปลอดภัย: แข็งแรง (Strong)";
        fill.style.backgroundColor = "#10b981";
      }
    });
  }

  const fillDemoBtn = document.getElementById("fill-demo-btn");
  if (fillDemoBtn) {
    fillDemoBtn.addEventListener("click", () => {
      const userEl = document.getElementById("username");
      const passEl = document.getElementById("password");
      if (userEl && passEl) {
        userEl.value = "demo";
        passEl.value = "Demo@Secure2026!";
      }
    });
  }

  const qrPanel = document.getElementById("qr-2fa-panel");
  const qrStatusPill = document.getElementById("qr-status-pill");
  const completeForm = document.getElementById("qr-complete-form");
  const rejectedForm = document.getElementById("qr-rejected-form");

  if (qrPanel && qrStatusPill && completeForm && rejectedForm) {
    const cid = qrPanel.getAttribute("data-cid");
    let remaining = parseInt(qrPanel.getAttribute("data-expires") || "120", 10);
    let stopped = false;

    const setStatus = (cls, msg) => {
      qrStatusPill.className = `alert ${cls}`;
      qrStatusPill.textContent = msg;
    };

    const poll = async () => {
      if (stopped) return;
      try {
        const res = await fetch(`/2fa/status?cid=${encodeURIComponent(cid)}`, {
          cache: "no-store",
        });
        if (!res.ok) {
          setStatus("alert-error", "เซสชัน 2FA หมดอายุ กรุณาเข้าสู่ระบบใหม่อีกครั้ง");
          stopped = true;
          return;
        }
        const data = await res.json();
        remaining = data.expires_in ?? remaining;

        if (data.status === "pending") {
          setStatus("alert-info", `รอการสแกนจากมือถือ (${remaining} วินาที)`);
        } else if (data.status === "scanned") {
          setStatus("alert-warn", `สแกน QR แล้ว! กรุณากดยืนยันบนมือถือ (${remaining} วินาที)`);
        } else if (data.status === "approved") {
          stopped = true;
          setStatus("alert-info", "ยืนยันบนมือถือสำเร็จ! กำลังเข้าสู่หน้าถัดไป...");
          completeForm.submit();
        } else if (data.status === "rejected") {
          stopped = true;
          setStatus("alert-error", "ปฏิเสธการเข้าสู่ระบบจากมือถือ กำลังพากลับ...");
          rejectedForm.submit();
        } else if (data.status === "expired") {
          stopped = true;
          setStatus("alert-warn", "QR Code หมดอายุแล้ว กรุณากดสร้าง QR Code ใหม่");
        }
      } catch {
        // Ignore transient network errors and retry on next poll
      }
    };

    const intervalId = setInterval(() => {
      if (stopped) {
        clearInterval(intervalId);
        return;
      }
      poll();
    }, 1500);
  }
});
