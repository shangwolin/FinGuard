# Status — 當前任務與版本進度

- **當前版本**：`v0.1.0-mvp`
- **當前階段**：階段 4 — 交付上線（MVP v0.1.0 已通過驗收）
- **最後更新**：2026-12-06

## 任務清單
- [x] 建立 VibeCoding 框架文件（agent, PRD, project_config, flow, frontend_spec, memory, acceptance）
- [x] 建立主頁面結構 `index.html` 與暗色金融資安主題 `src/styles/main.css`
- [x] 實作本地端個資脫敏與 Prompt Injection 偵測引擎 `src/engine/sanitizer.js`
- [x] 實作普通 AI vs. FinGuard 安全分析引擎 `src/engine/aiService.js` 與範本 `src/data/samples.js`
- [x] 實作左右對照介面與互動邏輯 `src/ui/app.js`
- [x] 建立自動化測試頁 `tests/test_engine.html` 與 PowerShell 驗收腳本 `scripts/check_acceptance.ps1`
- [x] 執行驗收腳本並確認全數通過
