# Tài liệu Tổng hợp Thư viện & Cấu hình Môi trường (`ENVIRONMENT.md`)

Tài liệu này tổng hợp đầy đủ yêu cầu hệ thống, danh sách thư viện phụ thuộc và toàn bộ biến môi trường để bất kỳ máy nào `git clone` dự án `TLCN_MULTI_AGENT` về đều có thể cài đặt và chạy ngay không lỗi.

---

## 1. Yêu cầu Hệ thống

| Thành phần | Mức tối thiểu | Mức khuyến nghị |
|---|---|---|
| **Hệ điều hành** | Linux (Ubuntu/Arch/Debian), Windows 10/11, macOS | Linux / Windows 11 |
| **Python** | `3.10+` | `3.11 – 3.14` (đã kiểm chứng trên `Python 3.14.10`) |
| **RAM** | 4 GB | 8 GB trở lên (nếu chạy thêm Ollama local) |
| **Ổ cứng trống** | ~1.5 GB (venv + dữ liệu vector) | ~3 GB (nếu tải thêm model Ollama `qwen2.5:1.5b` ~986 MB) |
| **Cổng mạng** | `8000` (Webhook API), `8501` (Streamlit Dashboard) | Đảm bảo 2 cổng chưa bị tiến trình khác chiếm |

---

## 2. Tổng hợp 15 Thư viện Phụ thuộc (`requirements.txt`)

Dự án không phụ thuộc gói build C++ nặng khi chạy trên Python 3.14; toàn bộ gói được khai báo trong [`requirements.txt`](requirements.txt):

| Nhóm chức năng | Tên gói (`requirements.txt`) | Phiên bản đã kiểm chứng | Ghi chú tương thích |
|---|---|---|---|
| **Validation & Schema** | `pydantic>=2.7.0` | `2.14.2` | Bắt buộc (`IncidentState`, `IncidentReport`, LLM JSON) |
| **Điều phối DAG** | `langgraph>=0.2.0` | `1.2.20` | Bắt buộc (`StateGraph`, `MemorySaver`) |
| **Core LLM Schema** | `langchain-core>=0.2.0` | `1.7.7` | Thư viện nền của LangGraph |
| **Dashboard UI** | `streamlit>=1.35.0` | `1.66.0` | Giao diện SOC Console cổng `8501` |
| **Webhook ASGI** | `starlette>=0.37.0` | `1.9.0` | HTTP Webhook Receiver cổng `8000` |
| **ASGI Server** | `uvicorn>=0.29.0` | `0.54.0` | Chạy Starlette server |
| **HTTP Client** | `requests>=2.31.0` | `2.34.2` | Gọi LLM Gateway, CTI, Discord Webhook |
| **Async HTTP** | `httpx>=0.27.0` | `0.28.1` | Transport/Async HTTP chuẩn Starlette |
| **Upload / Form** | `python-multipart>=0.0.9` | `0.0.32` | Hỗ trợ form upload trên Starlette/FastAPI |
| **Xuất Word (.docx)** | `python-docx>=1.1.0` | `1.2.0` | Xuất báo cáo NIST SP 800-61 `.docx` |
| **Vector Store (Python < 3.14)** | `chromadb>=0.5.0; python_version < "3.14"` | *(bỏ qua tự động trên 3.14)* | Tự cài trên Python 3.10–3.13; trên 3.14 hệ thống tự dùng `qdrant-client` / Fallback JSON |
| **Vector Store (Qdrant)** | `qdrant-client>=1.12.0` | `1.19.1` | Vector store tương thích tốt cả Python 3.14 |
| **Tính toán Vector** | `numpy>=1.26.0` | `2.5.5` | Hỗ trợ embedding & tính tương đồng RAG |
| **Cấu hình YAML (`.pi/`)** | `PyYAML>=6.0.1` | `6.0.3` | Nạp `routing.yaml`, `rag.yaml`, `llm.yaml` của `.pi/` |
| **Nạp `.env`** | `python-dotenv>=1.0.0` | `1.2.4` | Nạp biến môi trường runtime |

---

## 3. Hướng dẫn Cài đặt Chuẩn trên Máy Mới

### Trên Linux / macOS
```bash
git clone https://github.com/NguyenNam13/TLCN_MULTI_AGENT.git
cd TLCN_MULTI_AGENT

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt

cp .env.example .env
```

### Trên Windows (PowerShell)
```powershell
git clone https://github.com/NguyenNam13/TLCN_MULTI_AGENT.git
cd TLCN_MULTI_AGENT

py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt

Copy-Item .env.example .env
```

---

## 4. Cấu hình Biến Môi trường (`.env`)

Mở file `.env` vừa tạo từ [`.env.example`](.env.example) và điền các giá trị phù hợp:

### 4.1. LLM Router 4 Tầng (Chống giới hạn Request 429)
- **Tầng 1 — Primary Cloud (`gemini` / `openai_compatible` / `openrouter`):**
  - `LLM_PROVIDER_MODE=gemini`
  - `LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/chat/completions`
  - `LLM_API_KEY=<Key Google AI Studio>`
  - `LLM_FALLBACK_MODELS=gemini-3.5-flash-lite,gemini-3.1-flash-lite,gemini-3.1-flash-lite-preview`
  - `LLM_API_KEY_POOL=<Key1,Key2,...>` *(tùy chọn — nên tạo từ các Google Cloud Project khác nhau để nhân quota ngày Free Tier)*
  - Có thể gán key & model riêng cho từng agent: `AGENT_01_INGESTION_*` .. `AGENT_06_REPORTING_*` và `PI_COPILOT_*`.
- **Tầng 2 — Secondary Cloud (Dự phòng khi Primary Cloud hết quota):**
  - `LLM_SECONDARY_PROVIDER_MODE=openai_compatible`
  - `LLM_SECONDARY_BASE_URL=<Endpoint OpenAI-compatible dự phòng>`
  - `LLM_SECONDARY_API_KEY=<API Key dự phòng>`
  - `LLM_SECONDARY_MODEL=<Tên model dự phòng>`
- **Tầng 3 — Local Ollama (Chạy offline khi mất Internet):**
  - Cài Ollama tại https://ollama.com và tải model nhẹ:
    ```bash
    ollama serve
    ollama pull qwen2.5:1.5b
    ```
  - Cấu hình: `OLLAMA_URL=http://127.0.0.1:11434/api/chat`, `OLLAMA_MODEL=qwen2.5:1.5b`.
- **Tầng 4 — Deterministic CoT Engine:** Tự động kích hoạt nếu cả 3 tầng trên không khả dụng (không cần cấu hình).

### 4.2. Wazuh SIEM Webhook & Chống Bùng nổ Cảnh báo
- `WAZUH_OVA_IP`: IP máy Wazuh Manager OVA (ví dụ `192.168.65.161`; nếu chạy test cục bộ giữ `127.0.0.1`).
- `WAZUH_HOST_IP`: IP máy Host chạy dự án để Wazuh bắn webhook về (ví dụ `192.168.65.1`).
- `WAZUH_ALLOWED_IPS`: Danh sách IP được phép gửi webhook (`127.0.0.1,localhost,192.168.65.161`).
- `WAZUH_WEBHOOK_SECRET`: Secret xác thực header/HMAC khớp với `/var/ossec/etc/ossec.conf`.
- `WAZUH_WEBHOOK_DEDUP_WINDOW_SECONDS=45` & `WAZUH_WEBHOOK_BURST_COALESCE_SECONDS=20`: Khử trùng lặp & gom burst theo `(rule_id, agent_id)`.

### 4.3. Gửi Báo cáo Tự động (Gmail SMTP & Discord Webhook)
- **Gmail SMTP:** Bật xác thực 2 bước trên Gmail → tạo **App Password (16 ký tự)** → điền `SMTP_USER`, `SMTP_APP_PASSWORD`, `SOC_ALERT_EMAIL`, `SOC_AUTO_EMAIL_REPORT=true`.
- **Discord Webhook:** Tạo Incoming Webhook trên kênh Discord → điền `DISCORD_WEBHOOK_URL`, `SOC_AUTO_DISCORD_REPORT=true`.

---

## 5. Kiểm chứng Môi trường & Xử lý Lỗi Thường gặp

1. **Chạy Pre-flight Check (bắt buộc trước khi khởi động chính thức):**
   ```bash
   .venv/bin/python run_live_soc.py --check-only
   ```
   *(Windows: `.venv\Scripts\python.exe run_live_soc.py --check-only`)*
   Kết quả đạt yêu cầu phải hiển thị `Headless check PASS` ở cả 4 khối (`IncidentStore`, `StateGraph Pipeline`, `Webhook Server`, `Streamlit Dashboard`).

2. **Khắc phục nhanh các lỗi thường gặp trên máy mới:**
   - **Lỗi `Address already in use` (cổng `8000` hoặc `8501`):** Đang có tiến trình cũ chiếm cổng; đổi `WEBHOOK_PORT` trong `.env` hoặc tắt tiến trình cũ trước khi chạy lại.
   - **Lỗi `chromadb` khi dùng Python 3.14:** Đã được loại tự động bằng marker `python_version < "3.14"` trong `requirements.txt`; hệ thống dùng `qdrant-client` / Fallback JSON RAG mặc định không cần cài `chromadb`.
   - **Lỗi `429 RESOURCE_EXHAUSTED` trên Gemini Free Tier:** Không dùng chung 1 Google Cloud Project cho model `gemini-3.5-flash` (giới hạn 20 req/ngày/project); giữ cấu hình phân tải 3 model `flash-lite` + `LLM_FALLBACK_MODELS` hoặc bổ sung `LLM_SECONDARY_*` / Ollama `qwen2.5:1.5b`.
   - **Lỗi không gửi được Gmail (`535 Authentication failed`):** Kiểm tra `SMTP_APP_PASSWORD` phải là mật khẩu ứng dụng 16 ký tự (không dùng mật khẩu đăng nhập Gmail thường).
