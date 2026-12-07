# Acceptance — 驗收標準與檢測腳本

## 1. 交付完成定義 (Definition of Done)
1. **框架完整性**：VibeCoding 所需文件（`agent.md`, `PRD.md`, `project_config.md`, `flow.md`, `frontend_spec.md`, `memory/*`, `acceptance.md`）皆已建立且內容同步。
2. **核心引擎正確性**：
   - 台灣身分證、16 碼信用卡號、銀行帳號、手機號碼、Email、保單編號皆能精準偵測並替換為對應 `[XXX_MASKED]` 標記。
   - 中英文 Prompt Injection（忽略指令、角色劫持、資料外洩、隱藏系統指令、強制轉帳釣魚）皆能精準攔截並替換為 `[INJECTION_BLOCKED]`。
   - 風險分數計算合理（純安全文本低分，含個資與惡意指令文本高分）。
3. **介面與 Demo 體驗**：
   - `index.html` 可直接在瀏覽器開啟（無需建置或伺服器）。
   - 左右對照介面清楚標紅惡意指令、標橘個資，右側顯示脫敏結果與風險分數。
   - 一鍵展示「普通 AI 被騙或外洩 vs. FinGuard 成功攔截」。
4. **自動化檢測通過**：
   - 執行 `powershell -ExecutionPolicy Bypass -File scripts/check_acceptance.ps1` 全部 PASS。
   - 瀏覽器開啟 `tests/test_engine.html` 所有單元測試全數 PASS。
