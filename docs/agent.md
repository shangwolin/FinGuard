# Agent — FinGuard VibeCoding 框架大腦

## 1. 專案概述
- **專案名稱**：FinGuard（金融／文件「個資脫敏 ＋ 防 Prompt 注入」安全閘道）
- **核心方向**：AI Security × FinTech
- **當前階段**：階段 4 — 交付上線（MVP v0.1.0 已通過驗收）

## 2. 階段狀態表

| 階段 | 名稱 | 負責人角色 | 產出檔案 | 狀態 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | 需求接入 | Product Owner | `docs/PRD.md` | ✅ 完成 |
| 2 | 需求分析與架構契約 | Architect | `docs/project_config.md`, `docs/flow.md` | ✅ 完成 |
| 3 | 前端規格封裝 | UI/UX Designer | `docs/frontend_spec.md` | ✅ 完成 |
| 4 | 核心引擎與介面開發 | Full-Stack Engineer | `index.html`, `src/` | ✅ 完成 |
| 5 | QA 驗收與檢測 | QA Engineer | `docs/acceptance.md`, `scripts/check_acceptance.ps1`, `tests/test_engine.html` | ✅ 通過 |
| 6 | 交付與記憶更新 | Release Manager | `docs/memory/status.md`, `docs/memory/version.md` | ✅ 完成 |

## 3. 檔案路由表

- **框架流程來源**：`Vibe coding流程.md`
- **雙人工程與 UI/UX 分工表**：`docs/team_division.md`
- **產品需求**：`docs/PRD.md`
- **技術決策**：`docs/project_config.md`
- **交互規程**：`docs/flow.md`
- **前端規格**：`docs/frontend_spec.md`
- **記憶系統**：
  - 進度狀態：`docs/memory/status.md`
  - 版本歷史：`docs/memory/version.md`
  - 錯誤與預防：`docs/memory/bug_log.md`
- **驗收契約**：`docs/acceptance.md`

## 4. 調度原則
1. **上下文最小化**：開發每個模組前僅讀取對應規格檔案。
2. **決策串型化**：先完成 PRD、技術選型與交互規程，再進行程式碼實作。
3. **記憶外部化**：所有狀態變更、版本推進與已知問題均同步寫入 `docs/memory/`。
