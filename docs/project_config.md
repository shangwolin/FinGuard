# Project Config — 技術選型與不可逆決策

## 1. 技術架構決策

| 決策項目 | 選用方案 | 原因與考量（不可逆決策記錄） |
| :--- | :--- | :--- |
| **前端架構** | 原生 HTML5 + CSS3 + Vanilla JS（非模組化或相容 `file://` 的標準腳本架構） | 確保**零依賴、零建置步驟**，用戶可直接雙擊 `index.html` 開啟，也符合當前開發環境無須依賴 Node/npm 建置工具的限制；同時避免 ES Module 在 `file://` 協議下的 CORS 封鎖問題。 |
| **脫敏與偵測執行位置** | 100% 瀏覽器本地端（Client-Side） | 呼應 FinGuard「個資不落地、不外洩」的核心安全定位，原始敏感文本完全不會離開用戶裝置。 |
| **AI 呼叫模式** | 雙模式：內建本地模擬引擎（預設） + 選填 BYOK（OpenAI 相容 API） | 確保 Demo 現場在無網路或無 API Key 時仍可 100% 穩定展示「普通 AI vs. FinGuard」對比；同時支援真實 LLM 串接。 |
| **樣式系統** | 自訂暗色金融資安主題（CSS Variables + Glassmorphism） | 打造專業 AI Security × FinTech 儀表板質感，高對比度標示紅（攻擊）/ 橘（個資）/ 綠（安全）。 |
| **測試與驗收** | PowerShell 靜態與結構檢測腳本 + 瀏覽器內建自動化單元測試頁 (`tests/test_engine.html`) | 無需外部測試框架即可完成完整自動化驗證。 |

## 2. 目錄結構規劃

```text
c:\Users\user\Documents\126\
├── Vibe coding流程.md           # 框架原始說明
├── index.html                   # FinGuard 主應用程式入口
├── docs/
│   ├── agent.md                 # VibeCoding 框架大腦
│   ├── PRD.md                   # 產品需求文件
│   ├── project_config.md        # 技術選型（本檔案）
│   ├── flow.md                  # 用戶交互規程
│   ├── frontend_spec.md         # 前端視覺與元件規格
│   ├── acceptance.md            # 驗收標準與檢測腳本
│   └── memory/
│       ├── status.md            # 當前進度
│       ├── version.md           # 版本紀錄
│       └── bug_log.md           # 錯誤與預防規則
├── src/
│   ├── styles/
│   │   └── main.css             # 金融資安暗色主題樣式
│   ├── data/
│   │   └── samples.js           # 內建高風險帳單/保單/合約範本
│   ├── engine/
│   │   ├── sanitizer.js         # 個資脫敏 + Prompt Injection 偵測 + 風險評分引擎
│   │   └── aiService.js         # 普通 AI 模擬（遭劫持）vs. FinGuard 安全 AI 摘要與 BYOK 呼叫
│   └── ui/
│       └── app.js               # 介面互動、左右對照渲染、檔案上傳、對比展示控制
├── tests/
│   └── test_engine.html         # 核心引擎自動化測試頁
└── scripts/
    └── check_acceptance.ps1     # VibeCoding 驗收檢測腳本
```
