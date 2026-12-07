# Team Division — FinGuard 雙人工程拆分與 UI/UX 分工表

本文件依據 VibeCoding 框架，將 **FinGuard** 從 MVP 推進至企業級實用版本（`v1.0`）的工程拆分為 **Member A（核心安全引擎 & AI 閘道）** 與 **Member B（產品介面 & UI/UX 互動）**，確保兩人可平行開發、零檔案衝突、介面契約明確。

---

## 1. 角色定位與檔案歸屬矩陣（零衝突拆分）

| 角色 | 負責領域 | 專屬程式碼目錄／檔案（擁有寫入權） | 驗收交付物 |
| :--- | :--- | :--- | :--- |
| **Member A**<br>核心安全與 AI 引擎工程師 | 個資辨識演算法、Prompt Injection 防護規則、可逆脫敏 Vault、LLM 串接與自動化測試 | `src/engine/sanitizer.js`<br>`src/engine/aiService.js`<br>`src/data/samples.js`<br>`tests/test_engine.html` | 精準脫敏引擎（含演算法校驗）、多層次注入偵測、BYOK 真實 API 串接、單元測試全數 PASS |
| **Member B**<br>前端與 UI/UX 互動工程師 | 資訊架構（IA）、視覺設計系統、多視圖工作台、左右對照 Diff 互動、規則管理與本地歷史 | `index.html`<br>`src/styles/main.css`<br>`src/ui/app.js` | 專業側邊欄工作台、拖曳上傳、單筆放行/還原互動、規則中心、本地稽核歷史 |
| **共同維護**<br>（需雙方 Review） | 系統契約、PRD、分工進度與記憶系統 | `docs/agent.md`<br>`docs/PRD.md`<br>`docs/team_division.md`<br>`docs/memory/*` | 介面契約不破壞、版本與 Bug Log 同步更新 |

---

## 2. 模組功能深度拆分表

### A. Member A — 核心安全與 AI 引擎（Logic & Security）

| 模組 | 具體實作項目 | 深度要求（脫離 Demo 感） |
| :--- | :--- | :--- |
| **A1. 高精準個資偵測** | 台灣身分證字號、信用卡號、銀行帳號、手機、Email、保單號、中文姓名（上下文）、台灣地址、公司統編 | 身分證須通過**台灣身分證校驗碼演算法**；信用卡號須通過 **Luhn 演算法**，大幅降低一般數字誤報 |
| **A2. 可逆脫敏字典 (Token Vault)** | 將敏感資料替換為編號佔位符（如 `[ID_1]`、`[CARD_1]`）並建立本地 `vault` 映射表 | 提供 `rehydrate(text, vault)` 函式，讓 AI 回覆的摘要可在**用戶本地端一鍵還原**，雲端全程零接觸原值 |
| **A3. 多層次 Prompt Injection 攔截** | 系統標籤偽造、中英文指令劫持、資料外洩誘導、零寬字元/混淆指令偵測 | 區分嚴重度（`critical` / `high` / `medium`），並輸出具體攻擊向量分類與權重 |
| **A4. 自訂規則與放行機制** | 支援傳入 `customRules`（自訂敏感詞/正則）與 `ignoredValues`（單筆放行白名單） | 讓實務用戶能針對特定專有名詞放行，或加入企業內部機密代號 |
| **A5. AI 閘道服務** | 離線對比模擬引擎 ＋ 真實 OpenAI 相容 API 串接（BYOK） | 強制驗證送出 payload 僅包含 `sanitizedText`，並處理逾時、HTTP 錯誤與自動回退 |

### B. Member B — 產品介面與 UI/UX（Interface & Experience）

| 模組 | 具體實作項目 | 深度要求（脫離 Demo 感） |
| :--- | :--- | :--- |
| **B1. 工作台資訊架構 (IA)** | 左側固定導覽列（Sidebar）切換三大視圖：`安全閘道工作台`、`規則與 Vault 中心`、`本地稽核歷史` | 取代單頁長條堆疊，呈現專業資安產品（SaaS Dashboard）的層次與專注度 |
| **B2. 檔案輸入與拖曳體驗** | 支援 Drag & Drop 拖曳上傳區（`.txt/.csv/.md/.json`）、即時字數/行數統計、一鍵範本切換 | 拖曳經過時提供視覺高亮回饋，明確提示「100% 本地讀取不上傳」 |
| **B3. 左右對照審查 (Split Diff)** | 左側原文高亮（紅＝注入、橘＝個資）＋ 右側脫敏安全預覽 ＋ 一鍵複製 / 下載 `.txt` / 匯出 JSON | 支援點擊稽核明細「放行（不遮罩）」即時更新左右兩欄與風險分數 |
| **B4. AI 對比與本地還原體驗** | 並排呈現「普通 AI 遭劫持/外洩 vs. FinGuard 安全分析」，右側新增「🔓 本地端還原個資」切換開關 | 讓評審與用戶直觀體驗「雲端零外洩，但本地端依然看得到完整可讀報告」 |
| **B5. 規則中心與本地歷史** | 新增/刪除自訂遮罩詞、即時檢視當前 Token Vault 對照表、`localStorage` 儲存歷史稽核紀錄 | 支援點擊歷史紀錄一鍵回溯當時的風險統計，並提供清除全部本地紀錄功能 |

---

## 3. 雙人介面契約（Interface Contract）

Member A 透過 `window.FinGuard.Sanitizer` 暴露以下穩定介面供 Member B 呼叫，雙方修改時不得破壞簽名：

```javascript
// 1. 核心分析與脫敏
FinGuard.Sanitizer.analyze(rawText, {
  maskId: true,
  maskCard: true,
  maskAccount: true,
  maskPhone: true,
  maskEmail: true,
  maskPolicy: true,
  maskName: true,
  maskAddress: true,
  blockInjection: true,
  customRules: [{ id, label, pattern, token }], // 選填
  ignoredValues: ["..."]                        // 選填：單筆放行白名單
})
// 回傳：{ rawText, sanitizedText, matches, vault, piiCount, injectionCount, riskScore, riskLevel, breakdown }

// 2. 本地端安全還原（用於 AI 回覆後在本地還原檢視）
FinGuard.Sanitizer.rehydrate(textWithTokens, vault)
// 回傳：還原後的字串
```

---

## 4. 協作開發排程（Sprint 里程碑）

| 階段 | Member A 任務 | Member B 任務 | 整合驗收點 |
| :--- | :--- | :--- | :--- |
| **Sprint 1**<br>地基與契約 | 完成 `sanitizer.js` 演算法校驗（身分證/Luhn）與 `vault` 結構 | 完成 Sidebar 多視圖架構與 `main.css` 設計系統 | 雙方確認 `analyze()` 回傳格式完全吻合 |
| **Sprint 2**<br>深度功能 | 實作 `customRules`、`ignoredValues` 與 `rehydrate()` | 實作規則中心、單筆放行互動、拖曳上傳與本地歷史 | 可在介面新增自訂規則並即時生效 |
| **Sprint 3**<br>AI 對比與驗收 | 完善 `aiService.js` 對比邏輯與 `test_engine.html` 單元測試 | 實作 AI 回覆「本地安全還原」切換與匯出功能 | 執行 `check_acceptance.ps1` 與所有瀏覽器測試全數 PASS |
