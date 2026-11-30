# TLCN_MULTI_AGENT — Hệ thống SOC Multi-Agent Tự động Điều tra & Phản ứng Sự cố

Hệ thống **SOC Multi-Agent (SOAR + AI Copilot)** tích hợp **Wazuh SIEM**, điều phối **6 AI Agents** theo mô hình kết hợp **LangGraph `StateGraph` + Process Intelligence (`.pi/`)**, hỗ trợ **Scoped RAG**, **HITL/RBAC**, xuất báo cáo chuẩn **NIST SP 800-61** (`.md`, `.json`, `.docx`) và gửi cảnh báo tự động qua **Gmail SMTP / Discord Webhook**.

---

## 1. Cách Hoạt Động của Hệ thống

### 1.1. Luồng Xử lý Đầu cuối (End-to-End Pipeline)

```text
Endpoint (Win/Linux + Sysmon + Wazuh Agent)
   │  (Log thật -> Sysmon Event ID 1, 3, 10, 11, 4104...)
   ▼
Wazuh Manager OVA (local_rules.xml + custom-soc-webhook.py)
   │  POST /api/v1/webhooks/wazuh (HMAC-SHA256 + IP Whitelist + Burst Coalescing)
   ▼
Host SOC (run_live_soc.py -> cổng 8000 Webhook + cổng 8501 Dashboard)
   ├── Pass-1 (Passive Mode — LangGraph StateGraph + MemorySaver):
   │     01_ingestion -> 02_triage ─┬─ False Positive ──► closed_fp (Đóng, không gửi mail)
   │                                └─ Sự cố thật ─────► [03_threat_intel ∥ 04_rca] (Song song)
   │                                                          │
   │                                                          ▼
   │                                                     05_response -> hitl_approval -> 06_reporting
   │                                                          │
   │                                                          ▼
   │                                            Lưu JSON + Gửi Gmail (.docx/.md/.json) & Discord
   └── Pass-2 (Active Mode — PIController + SOC Copilot):
         Chuyên viên hỏi đáp / yêu cầu đào sâu trên Dashboard -> PITaskRouter ủy quyền
         đúng sub-agent trong `.pi/agents/` + Scoped RAG để phân tích lại và cập nhật CorrelationTrace.
```

### 1.2. Vai trò 6 Agents & Kiến trúc Kết hợp (`LangGraph` + `.pi/`)

| Thành phần | Vai trò cốt lõi |
|---|---|
| **`01_ingestion`** | Chuẩn hóa log thô Wazuh JSON/Sysmon/EventLog thành `ParsedEvent`, lọc log nhiễu/rỗng vào `FilteredLogStore`. |
| **`02_triage`** | Phân loại mức độ nghiêm trọng (`LOW` → `CRITICAL`), tính điểm tin cậy và sàng lọc False Positive (`closed_fp`). |
| **`03_threat_intel`** | Trích xuất IoC (IP, Hash, Domain, Command), đối chiếu Threat Feeds / Scoped RAG và ánh xạ **MITRE ATT&CK** (chạy song song với `04_rca`). |
| **`04_rca`** | Tái dựng cây tiến trình (Patient Zero → Child), phân tích chuỗi tấn công, **5-Whys**, **Ishikawa**, đánh giá **CIA & NĐ 13/2023/NĐ-CP**. |
| **`05_response`** | Đề xuất kế hoạch ứng phó theo NIST SP 800-61 kèm **Process Whitelist Guard** & phê duyệt **HITL / RBAC** (SOC Tier / SOC Manager). |
| **`06_reporting`** | Tổng hợp báo cáo NIST SP 800-61 (`.md`, `.json`, `.docx`), tính `T_triage` / `T_advisory` / `T_report` và tự động gửi Gmail / Discord. |
| **LangGraph `StateGraph`** | Điều phối đồ thị DAG chuẩn hóa ở Pass-1 (`MemorySaver` checkpoint, rẽ nhánh False Positive, chạy song song CTI ∥ RCA, điểm ngắt HITL). |
| **Process Intelligence (`.pi/`)** | Chuẩn hóa Prompt, Skills, Scoped RAG riêng cho từng agent, dựng `CorrelationTrace` 4 bước và điều phối linh hoạt ở Pass-2 (Active Mode). |

### 1.3. Cơ chế LLM Router 4 Tầng Chống Rate-Limit (`HTTP 429`)

Mỗi agent dùng **API Key và Model độc lập** (khai báo trong `.env`), đi qua bộ định tuyến [`HybridLLMProvider`](src/lib/llm_router/hybrid_provider.py) 4 tầng tự động:
1. **Tầng 1 — Primary Cloud (`Key Pool × LLM_FALLBACK_MODELS`):** Gặp `429` hết quota ngày sẽ **fail-fast** (không retry ngủ chờ), đưa cặp `(key, model)` vào cooldown và xoay ngay sang key/model kế tiếp.
2. **Tầng 2 — Secondary Cloud (`LLM_SECONDARY_*`):** Tự động chuyển sang gateway OpenAI-compatible dự phòng nếu toàn bộ Primary Cloud bị giới hạn.
3. **Tầng 3 — Local Ollama (`qwen2.5:1.5b`):** Chạy LLM cục bộ khi mất Internet hoặc toàn bộ Cloud quá tải.
4. **Tầng 4 — Deterministic CoT Engine:** Đảm bảo pipeline luôn trả về kết quả chuẩn schema ngay cả khi mất toàn bộ LLM.

---

## 2. Cấu trúc Thư mục Dự án (Runtime)

```text
TLCN_MULTI_AGENT/
├── run_live_soc.py           # Entrypoint khởi chạy đồng thời Webhook (:8000) & Dashboard (:8501)
├── requirements.txt          # Danh sách 15 thư viện Python cần thiết
├── ENVIRONMENT.md            # Hướng dẫn chi tiết thư viện, phiên bản, biến .env & xử lý lỗi
├── .env.example              # Mẫu cấu hình môi trường (sao chép thành `.env` trước khi chạy)
├── .pi/                      # Đặc tả Process Intelligence: routing, policies, 6 sub-agents & skills
├── src/
│   ├── logic/                # Tầng 1: Điều phối LangGraph, PIController, Copilot & luồng từng Agent
│   ├── modules/              # Tầng 2: Webhook Starlette, Pipeline, Dashboard, RAG, Notifications, Reporting
│   └── lib/                  # Tầng 3: Config, Schemas, IncidentStore, LLM Router 4 tầng, MITRE, RBAC
├── design/                   # Design tokens (Dark SOC), layout contracts & UI components không icon
├── data/
│   ├── raw/wazuh/            # 4 file dữ liệu kịch bản mẫu Wazuh
│   ├── knowledge_docs/       # Tài liệu Sigma/playbook phục vụ RAG
│   ├── chromadb/             # Kho fallback RAG JSON mặc định
│   └── models/               # Hồ sơ log mẫu cho ingestion/training
└── scripts/eve_demo/         # Script tích hợp Wazuh OVA (local_rules.xml, webhook) & Runbook demo lab
```

---

## 3. Hướng dẫn Cài đặt & Chạy Nhanh

Xem chi tiết đầy đủ thư viện, phiên bản và cách sửa lỗi tại **[ENVIRONMENT.md](ENVIRONMENT.md)**.

### Bước 1: Clone mã nguồn và cài đặt môi trường ảo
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
Mở `.env` và điền ít nhất `LLM_API_KEY` (Google Gemini hoặc OpenAI-compatible). Tùy chọn bổ sung `SMTP_USER`/`SMTP_APP_PASSWORD` (Gmail), `DISCORD_WEBHOOK_URL` (Discord), và thông số `WAZUH_*` nếu kết nối Wazuh OVA thật.

### Bước 3: Kiểm tra khởi động (Pre-flight Check)
```bash
.venv/bin/python run_live_soc.py --check-only
```
Xác nhận tất cả 4 khối đều báo `[✓]` và `Headless check PASS`.

### Bước 4: Khởi chạy hệ thống
```bash
.venv/bin/python run_live_soc.py
# Hoặc chạy tách riêng từng thành phần:
.venv/bin/python run_live_soc.py --webhook-only
.venv/bin/python run_live_soc.py --ui-only
```
- **SOC Web Console (Dashboard):** http://127.0.0.1:8501
- **Webhook Health Check:** http://127.0.0.1:8000/api/v1/health
- **Endpoint nhận cảnh báo Wazuh:** `POST http://<WAZUH_HOST_IP>:8000/api/v1/webhooks/wazuh`

*(Nếu triển khai trên hạ tầng lab ảo hóa EVE-NG + Wazuh Manager OVA + Endpoint Windows/Linux, xem hướng dẫn từng bước tại [`scripts/eve_demo/EVE_DEMO_RUNBOOK.md`](scripts/eve_demo/EVE_DEMO_RUNBOOK.md).)*
