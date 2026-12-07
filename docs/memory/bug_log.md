# Bug Log — 錯誤紀錄、修復方式與預防規則

| 日期 | 問題描述 | 根本原因 | 修復方式 | 預防規則 |
| :--- | :--- | :--- | :--- | :--- |
| 2026-12-06 | 開發環境無法直接呼叫本機 Node/Python CLI（權限受限） | 沙盒權限隔離外部執行檔 | 採用零依賴純前端架構（相容 `file://` 直接開啟），並以 PowerShell 撰寫靜態與規則驗收腳本 | 建構前先確認執行環境工具可用性，將決策記錄於 `project_config.md` |
| 2026-12-06 | ES Modules (`type="module"`) 在 `file://` 協議下會觸發瀏覽器 CORS 錯誤 | 瀏覽器安全性政策限制本地檔案跨檔匯入 | 採用標準 `<script defer>` 搭配全域命名空間 `window.FinGuard` | 純前端離線專案一律避免在 `index.html` 使用 `type="module"` |
