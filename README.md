# TLCN_MULTI_AGENT — Hệ thống SOC Multi-Agent Phát hiện, Điều tra & Khuyến nghị Sự cố

Hệ thống **SOC Multi-Agent (Detection, Investigation & Advisory-Only SOC Handoff)** tích hợp **Wazuh SIEM**, điều phối **6 AI Agents** theo kiến trúc kết hợp **LangGraph `StateGraph` + Process Intelligence (`.pi/`)**, hỗ trợ **Webhook Alert Correlator**, **Scoped RAG**, **Safety Guard / HITL-RBAC**, xuất báo cáo chuẩn **NIST SP 800-61** (`.md`, `.json`, `.docx`) và gửi cảnh báo tự động qua **Gmail SMTP / Discord Webhook**.

> **Phạm vi vận hành (Advisory-Only):** Hệ thống tập trung **Phát hiện → Tương quan cảnh báo → Điều tra nguyên nhân gốc → Đóng gói Khuyến nghị & Kịch bản tham khảo (SOC Handoff)** để đội ngũ SOC rà soát và thực thi thủ công; **không** tự động thi hành chặn IP hay cô lập máy chủ trên hạ tầng đích.

---

## 1. Kiến trúc & Luồng Xử lý

### 1.1. Luồng Xử lý Đầu cuối (End-to-End Pipeline)

```text
Endpoint (Windows/Linux + Sysmon + PowerShell 4104 + Wazuh FIM)
   │  (Telemetry: Process Creation, Network Connect, FIM syscheck, Auth 4625...)
   ▼
Wazuh Manager OVA (scripts/wazuh/local_rules.xml + custom-soc-webhook.py)
   │  POST /api/v1/webhooks/wazuh (HMAC-SHA256 + IP Whitelist + Telemetry Dedup)
   ▼
Host SOC (run_live_soc.py -> Webhook :8000 + Dashboard :8501)
   ├── AlertCorrelator & Debounce Window (gộp cảnh báo cùng chuỗi trên cùng host)
   │
   ├── Pass-1 (Passive Mode — LangGraph StateGraph + MemorySaver):
   │     01_ingestion -> 02_triage ─┬─ False Positive ──► closed_fp (Đóng sớm, không gửi mail)
   │                                └─ Sự cố thật ─────► [03_threat_intel ∥ 04_rca] (Song song)
   │                                                          │
   │                                                          ▼
   │                                                     05_response -> hitl/safety_guard -> 06_reporting
   │                                                          │
   │                                                          ▼
   │                                            Lưu JSON + Gửi Gmail (.docx/.md/.json) & Discord
   └── Pass-2 (Active Mode — PIController + SOC Copilot):
         Chuyên viên truy vấn / yêu cầu điều tra sâu trên Dashboard -> PITaskRouter điều phối
         sub-agent trong `.pi/agents/` + Scoped RAG để phân tích bổ sung và cập nhật CorrelationTrace.
```

### 1.2. Vai trò 6 Agents & Thành phần Cốt lõi

| Thành phần | Chức năng chính |
|---|---|
| **`01_ingestion`** | Chuẩn hóa log Wazuh JSON / Sysmon / EventLog / FIM `syscheck` thành `ParsedEvent`, giải mã đa tầng PowerShell Base64 (`-e`, `-ec`, `-enc`, `-EncodedCommand`), lọc log nhiễu vào `FilteredLogStore`. |
| **`02_triage`** | Thẩm định 3 mô hình (Heuristic + LLM-CoT + MITRE/IoC), phân loại mức độ (`LOW` → `CRITICAL`) và chặn sớm False Positive (`closed_fp`) chống Alert Fatigue. |
| **`03_threat_intel`** | Trích xuất IoC ngoại lai (`IP`, `URL`, `Domain`, `Hash`), đối soát Threat Feeds + Internal Watchlist (`data/cti/local_lab_watchlist.json`) + Scoped RAG, ánh xạ **MITRE ATT&CK** (tách riêng `T1003.002` SAM với `T1003.001` LSASS), xử lý trung thực sự cố hành vi nội bộ không có IoC mạng. |
| **`04_rca`** | Dựng cây tiến trình (`Patient Zero → Child`, không gán tiến trình giả cho log auth/FIM), tạo dòng thời gian kèm lệnh đã giải mã, chống suy diễn sai Vector xâm nhập, phân tích **5-Whys**, **Ishikawa**, **CIA** & **NĐ 13/2023/NĐ-CP**. |
| **`05_response`** | Sinh Gói Khuyến nghị theo **NIST SP 800-61** ở chế độ **Advisory-Only** (hỗ trợ Workgroup, `BLOCK_IP` hai chiều, kịch bản tham khảo PowerShell/Bash/Rollback), bảo vệ tiến trình hệ thống (`RBAC`) & kiểm soát **HITL / Safety Guard**. |
| **`06_reporting`** | Tổng hợp báo cáo 9 mục chuẩn **NIST SP 800-61** (`.md`, `.json`, `.docx`), kiểm định **Gate 8B (`ADVISORY READY 3/3 — BÀN GIAO SOC`)**, đo độ trễ thực (`T_triage`, `T_advisory`, `T_report`) và gửi **Gmail / Discord**. |
| **`AlertCorrelator`** | Liên kết các cảnh báo cùng host/kill-chain/PID trong cửa sổ `WAZUH_CORRELATION_WINDOW_SECONDS` và gom burst ngắn qua `WAZUH_CORRELATION_DEBOUNCE_SECONDS` thành một `IncidentState` thống nhất. |
| **Process Intelligence (`.pi/`)** | Quản lý đặc tả, chính sách an toàn, skills và Scoped RAG riêng cho 6 agent ở cả Pass-1 và Pass-2 (SOC Copilot Active Mode). |

### 1.3. Cơ chế LLM Router 4 Tầng Chống Rate-Limit (`HTTP 429`)

Mỗi agent sử dụng cấu hình **API Key và Model độc lập** trong `.env`, đi qua bộ định tuyến [`HybridLLMProvider`](src/lib/llm_router/hybrid_provider.py) 4 tầng:
1. **Tầng 1 — Primary Cloud (`Key Pool × LLM_FALLBACK_MODELS`):** Gặp `429` sẽ fail-fast, đưa cặp `(key, model)` vào cooldown và xoay vòng ngay sang key/model kế tiếp.
2. **Tầng 2 — Secondary Cloud (`LLM_SECONDARY_*`):** Tự động chuyển sang endpoint OpenAI-compatible dự phòng khi Primary Cloud hết quota.
3. **Tầng 3 — Local Ollama (`qwen2.5:1.5b`):** Dự phòng LLM cục bộ khi mất kết nối Internet.
4. **Tầng 4 — Deterministic CoT Engine:** Đảm bảo pipeline luôn hoàn tất điều tra và xuất báo cáo chuẩn schema ngay cả khi toàn bộ LLM ngoại tuyến.

---

## 2. Cấu trúc Thư mục Hệ thống (Runtime)

```text
TLCN_MULTI_AGENT/
├── run_live_soc.py               # Entrypoint khởi chạy Webhook (:8000) & Dashboard (:8501) (tắt sinh .pyc)
├── requirements.txt              # Danh sách thư viện Python cần thiết
├── ENVIRONMENT.md                # Hướng dẫn cấu hình môi trường, biến .env và xử lý lỗi
├── .env.example                  # Mẫu cấu hình môi trường (sao chép thành `.env` trước khi chạy)
├── .pi/                          # Đặc tả Process Intelligence: routing, policies, 6 sub-agents & skills
├── src/
│   ├── logic/                    # Tầng 1: LangGraph orchestrator, PIController, Copilot & Agent flows
│   ├── modules/                  # Tầng 2: Webhook + AlertCorrelator, Pipeline, Dashboard, RAG, Reporting, Notifications
│   ├── lib/                      # Tầng 3: Config, Schemas, IncidentStore, Parsers, Deobfuscator, LLM Router, RBAC
│   └── {agents,api,copilot,core,eval,tools,ui}/  # Compatibility shims
├── design/                       # Design tokens (Dark SOC), layout contracts, workflow asset & templates báo cáo
├── data/
│   ├── chromadb/                 # Kho vector RAG & fallback JSON
│   ├── cti/                      # Internal Lab/SOC Watchlist (`local_lab_watchlist.json`)
│   ├── knowledge_docs/           # Tài liệu Sigma / playbook phục vụ RAG
│   ├── models/                   # Hồ sơ chữ ký nền (`trained_log_profiles.json`)
│   ├── raw/wazuh/                # 4 kịch bản JSON mẫu phục vụ nạp thử & pre-flight check Dashboard
│   ├── incidents/                # Lưu trữ trạng thái sự cố JSON (Runtime)
│   ├── filtered_logs/            # Log đã lọc nhiễu (Runtime)
│   └── outbox/                   # Lưu gói `.eml` dự phòng khi chưa cấu hình SMTP
└── scripts/
    └── wazuh/                    # Tệp triển khai trên Wazuh Manager OVA (`local_rules.xml`, `custom-soc-webhook.py`)
```

---

## 3. Hướng dẫn Cài đặt & Khởi chạy Hệ thống

Xem hướng dẫn chi tiết từng biến môi trường và cách xử lý lỗi tại **[ENVIRONMENT.md](ENVIRONMENT.md)**.

### Bước 1: Cài đặt môi trường ảo Python
```bash
git clone https://github.com/NguyenNam13/TLCN_MULTI_AGENT.git
cd TLCN_MULTI_AGENT

python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install --upgrade pip
pip install -r requirements.txt
```

### Bước 2: Cấu hình biến môi trường (`.env`)
```bash
cp .env.example .env             # Windows: Copy-Item .env.example .env
```
Điền khóa API LLM (`LLM_API_KEY` hoặc các khóa `AGENT_01_*`..`PI_COPILOT_*`), cấu hình nhận/gửi cảnh báo nếu dùng (`SMTP_*`, `DISCORD_WEBHOOK_URL`), và các thông số kết nối Wazuh:
- `WAZUH_OVA_IP`, `WAZUH_ALLOWED_IPS`, `WAZUH_WEBHOOK_SECRET`, `WAZUH_MIN_LEVEL=7`
- `WAZUH_CORRELATION_WINDOW_SECONDS=90`, `WAZUH_CORRELATION_DEBOUNCE_SECONDS=4`
- `SOC_AUTO_ADVISORY_REPORT=true` (tự động đóng gói Advisory & gửi báo cáo khi có sự cố thật)

### Bước 3: Kiểm tra khởi động (Pre-flight Check)
```bash
.venv/bin/python run_live_soc.py --check-only
```
Xác nhận cả 4 khối hệ thống đều báo `[✓]` và `Headless check PASS`.

### Bước 4: Khởi chạy hệ thống
```bash
.venv/bin/python run_live_soc.py
# Hoặc chạy riêng từng dịch vụ:
.venv/bin/python run_live_soc.py --webhook-only
.venv/bin/python run_live_soc.py --ui-only
```
- **SOC Web Console (Dashboard):** `http://127.0.0.1:8501`
- **Webhook Health Check:** `http://127.0.0.1:8000/api/v1/health`
- **Endpoint nhận cảnh báo Wazuh:** `POST http://<WAZUH_HOST_IP>:8000/api/v1/webhooks/wazuh`

---

## 4. Triển khai Tích hợp trên Wazuh Manager OVA

Từ thư mục gốc dự án trên máy Host, chép 2 tệp trong `scripts/wazuh/` lên máy chủ **Wazuh Manager OVA**:
```bash
scp scripts/wazuh/custom-soc-webhook.py wazuh-user@<WAZUH_OVA_IP>:/tmp/custom-soc-webhook.py
scp scripts/wazuh/local_rules.xml wazuh-user@<WAZUH_OVA_IP>:/tmp/local_rules.xml
```

Trên shell của **Wazuh Manager OVA**:
```bash
sudo mv /tmp/custom-soc-webhook.py /var/ossec/integrations/custom-soc-webhook.py
sudo chown root:wazuh /var/ossec/integrations/custom-soc-webhook.py
sudo chmod 750 /var/ossec/integrations/custom-soc-webhook.py

sudo cp /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/rules/local_rules.xml.bak 2>/dev/null || true
sudo mv /tmp/local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo chown root:wazuh /var/ossec/etc/rules/local_rules.xml
sudo chmod 660 /var/ossec/etc/rules/local_rules.xml

sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```
*(Đảm bảo `<integration>` trong `/var/ossec/etc/ossec.conf` trên Wazuh Manager trỏ `<hook_url>` về `http://<WAZUH_HOST_IP>:8000/api/v1/webhooks/wazuh` cùng `<api_key>` khớp `WAZUH_WEBHOOK_SECRET`.)*
